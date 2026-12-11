"""National, tax, health and bank identifiers by region, each with its check digit (where the issuer has one) and the
context words that must, or may, be near it.

Each identifier is one :class:`IdRule`: a pattern, a validator and its context words. ``base`` is the confidence
without a context word nearby; ``0`` means the rule reports nothing unless a context word is near. That is the rule
for every bare run of digits whose check digit lets through one random number in ten or eleven (a Saudi ID, an NHS
number, a BSN, a TFN, an ABA routing number): alone they are as often an order number, a phone number or a
timestamp. Values with letters in fixed places and a check letter (a Singapore NRIC, a Spanish DNI, an Italian
codice fiscale) or a written format of their own (a CPF as ``000.000.000-00``) are reported without one.

The extension carries the same rules (extension/src/identifiers.ts); packages/shared/testdata/identifier_vectors.json
holds the cases both must agree on (tests/test_detection_identifiers.py, extension/src/identifiers.test.ts).

Check-digit algorithms and where they are documented:

- Aadhaar: Verhoeff (UIDAI, "Aadhaar Number" structure; Verhoeff 1969), 12 digits, never starting 0 or 1.
- India PAN: fixed structure ``AAAPA9999A`` whose 4th letter is the holder type (Income Tax Department, Form 49A
  instructions); the last letter is a check letter whose algorithm is not published, so only the structure is checked.
- India GSTIN: 2-digit state code, PAN, entity number, ``Z`` and a base-36 check character (GSTN, GSTIN format).
- Saudi national ID (starts 1) and Iqama (starts 2): 10 digits, Luhn (NIC / Absher documentation of the ID number).
- Kuwait civil ID: century digit, YYMMDD, serial, and a mod-11 check digit with weights 2,1,6,3,7,9,10,5,8,4,2 (PACI).
- Qatar QID: century digit, YY, ISO 3166 numeric nationality, serial (MOI); no published check digit.
- Bahrain CPR: YYMM, serial, check (Information & eGovernment Authority); only the date is checked.
- Oman civil number: 7 to 9 digits (ROP); context only.
- Singapore NRIC / FIN: weights 2,7,6,5,4,3,2, offset 4 for T/G and 3 for M, mod 11, check letter (ICA).
- Canada SIN: 9 digits, Luhn, never starting 0 or 8 (Employment and Social Development Canada).
- Brazil CPF and CNPJ: two mod-11 check digits each (Receita Federal).
- Australia TFN: weights 1,4,3,7,5,8,6,9,10 (8 digits: 10,7,8,4,6,3,5,1), sum divisible by 11 (ATO).
- Australia Medicare card: first digit 2-6, weights 1,3,7,9,1,3,7,9 mod 10 is the 9th digit (Services Australia).
- UK NHS number: weights 10..2, 11 - (sum mod 11), 11 is 0 and 10 is never issued (NHS Data Dictionary).
- UK driving licence: DVLA's 16-character layout (surname, decade, month (+50), day, year, initials, digit, 2 letters).
- Spain DNI / NIE: the number mod 23 picks the check letter; NIE X/Y/Z stand for 0/1/2 (Real Decreto 1553/2005).
- Italy codice fiscale: odd/even character tables, sum mod 26 is the check letter (DM 23/12/1976), omocodia letters.
- France NIR: 13 digits and a key of 97 - (number mod 97); Corsica 2A/2B count as 19/18 (INSEE).
- Germany Steuer-ID: ISO 7064 MOD 11,10, and one digit of the first ten repeated twice or three times (BZSt).
- Netherlands BSN: the 11-proof (weights 9..2 and -1) (Wet algemene bepalingen burgerservicenummer).
- Poland PESEL: weights 1,3,7,9,1,3,7,9,1,3, check (10 - sum mod 10) mod 10, birth date with the century in the month.
- Sweden personnummer: birth date (day + 60 for a samordningsnummer) and Luhn over the 10 digits (Skatteverket).
- US ITIN: 9XX-(50-65|70-88|90-92|94-99)-XXXX (IRS); US passport: 9 digits or a letter and 8 digits, context only.
- ABA routing number: weights 3,7,1, sum divisible by 10, with a Federal Reserve prefix (ABA, Fed routing rules).
- VAT: country prefix and shape, with the check where it is public (DE MOD 11,10, IT Luhn, FR key, BE mod 97), and the
  Saudi (15 digits, 3...3) and UAE TRN (15 digits, 100...) shapes; context words are always required.
- NPI: Luhn over "80840" and the 10 digits (CMS, NPI check digit).
- DEA registration number: (d1+d3+d5) + 2*(d2+d4+d6), last digit is the 7th digit (DEA, 21 CFR 1301).
- Medicare MBI: CMS's 11-character layout (no S, L, O, I, B, Z); no check digit.
- Medical record numbers, health plan member IDs and ICD-10 codes: no structure of their own, so only after a context
  word ("MRN", "member ID", "diagnosis").
"""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable

# ---------------------------------------------------------------------------------------------------------------------
# Check digits
# ---------------------------------------------------------------------------------------------------------------------


def only_digits(value: str) -> str:
    return "".join(ch for ch in value if "0" <= ch <= "9")


def luhn(digits: str) -> bool:
    if not digits or not digits.isdigit():
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        digit = ord(char) - 48
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff(digits: str) -> bool:
    if not digits or not digits.isdigit():
        return False
    check = 0
    for index, char in enumerate(reversed(digits)):
        check = _VERHOEFF_D[check][_VERHOEFF_P[index % 8][ord(char) - 48]]
    return check == 0


def aadhaar_valid(value: str) -> bool:
    digits = only_digits(value)
    return len(digits) == 12 and digits[0] not in "01" and len(set(digits)) > 1 and verhoeff(digits)


_PAN_RE = re.compile(r"[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]")


def in_pan_valid(value: str) -> bool:
    return bool(_PAN_RE.fullmatch(value)) and value[5:9] != "0000"


_B36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def gstin_valid(value: str) -> bool:
    gstin = value.upper()
    if not re.fullmatch(r"\d{2}[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]", gstin):
        return False
    if not 1 <= int(gstin[:2]) <= 38 and gstin[:2] not in ("97", "99"):
        return False
    total = 0
    for index, char in enumerate(gstin[:14]):
        product = _B36.index(char) * (2 if index % 2 else 1)
        total += product // 36 + product % 36
    return _B36[(36 - total % 36) % 36] == gstin[14]


def saudi_id_valid(value: str) -> bool:
    digits = only_digits(value)
    return len(digits) == 10 and digits[0] in "12" and len(set(digits[1:])) > 1 and luhn(digits)


def _date_ok(year: int, month: int, day: int) -> bool:
    try:
        dt.date(year, month, day)
    except ValueError:
        return False
    return True


_KW_WEIGHTS = (2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)


def kuwait_civil_id_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) != 12 or digits[0] not in "23":
        return False
    century = 1900 if digits[0] == "2" else 2000
    if not _date_ok(century + int(digits[1:3]), int(digits[3:5]), int(digits[5:7])):
        return False
    remainder = sum(int(d) * w for d, w in zip(digits, _KW_WEIGHTS)) % 11
    return 11 - remainder == int(digits[11])


def qatar_qid_valid(value: str) -> bool:
    digits = only_digits(value)
    return len(digits) == 11 and digits[0] in "23" and 4 <= int(digits[3:6]) <= 894


def bahrain_cpr_valid(value: str) -> bool:
    digits = only_digits(value)
    return len(digits) == 9 and 1 <= int(digits[2:4]) <= 12


def oman_civil_valid(value: str) -> bool:
    digits = only_digits(value)
    return 7 <= len(digits) <= 9 and digits[0] != "0" and len(set(digits)) > 1


_NRIC_WEIGHTS = (2, 7, 6, 5, 4, 3, 2)
_NRIC_LETTERS = {"ST": "JZIHGFEDCBA", "FG": "XWUTRQPNMLK", "M": "XWUTRQPNJLK"}


def sg_nric_valid(value: str) -> bool:
    nric = value.upper()
    if not re.fullmatch(r"[STFGM]\d{7}[A-Z]", nric):
        return False
    total = sum(int(d) * w for d, w in zip(nric[1:8], _NRIC_WEIGHTS))
    total += {"T": 4, "G": 4, "M": 3}.get(nric[0], 0)
    table = next(letters for prefixes, letters in _NRIC_LETTERS.items() if nric[0] in prefixes)
    return table[total % 11] == nric[8]


def ca_sin_valid(value: str) -> bool:
    digits = only_digits(value)
    return len(digits) == 9 and digits[0] not in "08" and len(set(digits)) > 1 and luhn(digits)


def _cpf_digit(digits: str, start_weight: int) -> int:
    total = sum(int(d) * w for d, w in zip(digits, range(start_weight, 1, -1)))
    remainder = (total * 10) % 11
    return 0 if remainder == 10 else remainder


def br_cpf_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    return _cpf_digit(digits[:9], 10) == int(digits[9]) and _cpf_digit(digits[:10], 11) == int(digits[10])


_CNPJ_W1 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
_CNPJ_W2 = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)


def _cnpj_digit(digits: str, weights: tuple[int, ...]) -> int:
    remainder = sum(int(d) * w for d, w in zip(digits, weights)) % 11
    return 0 if remainder < 2 else 11 - remainder


def br_cnpj_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) != 14 or len(set(digits)) == 1:
        return False
    return _cnpj_digit(digits[:12], _CNPJ_W1) == int(digits[12]) and _cnpj_digit(digits[:13], _CNPJ_W2) == int(digits[13])


def au_tfn_valid(value: str) -> bool:
    digits = only_digits(value)
    weights = {9: (1, 4, 3, 7, 5, 8, 6, 9, 10), 8: (10, 7, 8, 4, 6, 3, 5, 1)}.get(len(digits))
    if not weights or len(set(digits)) == 1:
        return False
    return sum(int(d) * w for d, w in zip(digits, weights)) % 11 == 0


def au_medicare_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) not in (10, 11) or digits[0] not in "23456":
        return False
    return sum(int(d) * w for d, w in zip(digits[:8], (1, 3, 7, 9, 1, 3, 7, 9))) % 10 == int(digits[8])


def uk_nhs_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) != 10 or len(set(digits)) == 1:
        return False
    check = 11 - sum(int(d) * w for d, w in zip(digits[:9], range(10, 1, -1))) % 11
    if check == 11:
        check = 0
    return check != 10 and check == int(digits[9])


def uk_driving_licence_valid(value: str) -> bool:
    licence = value.upper()
    if not re.fullmatch(r"[A-Z9]{5}\d{6}[A-Z9]{2}\d[A-Z]{2}", licence) or not licence[0].isalpha():
        return False
    month = int(licence[6:8])
    if month > 50:
        month -= 50
    return 1 <= month <= 12 and 1 <= int(licence[8:10]) <= 31


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def es_dni_valid(value: str) -> bool:
    compact = re.sub(r"[\s\-]", "", value).upper()
    if re.fullmatch(r"\d{8}[A-Z]", compact):
        number = int(compact[:8])
    elif re.fullmatch(r"[XYZ]\d{7}[A-Z]", compact):
        number = int(str("XYZ".index(compact[0])) + compact[1:8])
    else:
        return False
    return _DNI_LETTERS[number % 23] == compact[-1]


_CF_ODD = {
    **dict(zip("0123456789", (1, 0, 5, 7, 9, 13, 15, 17, 19, 21))),
    **dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ", (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23))),
}
_CF_RE = re.compile(r"[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]")


def _cf_even(char: str) -> int:
    return int(char) if char.isdigit() else ord(char) - 65


def it_codice_fiscale_valid(value: str) -> bool:
    code = value.upper()
    if not _CF_RE.fullmatch(code):
        return False
    total = sum(_CF_ODD[ch] if index % 2 == 0 else _cf_even(ch) for index, ch in enumerate(code[:15]))
    return chr(65 + total % 26) == code[15]


def fr_nir_valid(value: str) -> bool:
    compact = re.sub(r"\s", "", value).upper()
    if not re.fullmatch(r"[12378]\d{4}(?:\d{2}|2[AB])\d{8}", compact):
        return False
    month = int(compact[3:5])
    if month == 0 or 13 <= month <= 19:
        return False
    department = {"2A": "19", "2B": "18"}.get(compact[5:7], compact[5:7])
    body = compact[:5] + department + compact[7:13]
    return 97 - int(body) % 97 == int(compact[13:15])


def _iso7064_mod11_10(digits: str) -> int:
    product = 10
    for char in digits:
        total = (int(char) + product) % 10
        if total == 0:
            total = 10
        product = (total * 2) % 11
    check = 11 - product
    return 0 if check == 10 else check


def de_steuer_id_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) != 11 or digits[0] == "0":
        return False
    counts = Counter(digits[:10])
    repeated = [d for d, c in counts.items() if c > 1]
    if len(repeated) != 1 or counts[repeated[0]] not in (2, 3):
        return False
    if counts[repeated[0]] == 3 and repeated[0] * 3 in digits[:10]:
        return False
    return _iso7064_mod11_10(digits[:10]) == int(digits[10])


def nl_bsn_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) == 8:
        digits = "0" + digits
    if len(digits) != 9 or int(digits) == 0:
        return False
    total = sum(int(d) * w for d, w in zip(digits[:8], range(9, 1, -1))) - int(digits[8])
    return total % 11 == 0


def pl_pesel_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) != 11:
        return False
    year, month, day = int(digits[0:2]), int(digits[2:4]), int(digits[4:6])
    century = (1900, 2000, 2100, 2200, 1800)[month // 20] if month < 100 else 0
    if not _date_ok(century + year, month % 20, day):
        return False
    total = sum(int(d) * w for d, w in zip(digits[:10], (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)))
    return (10 - total % 10) % 10 == int(digits[10])


def se_personnummer_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) == 12:
        years = [int(digits[:4])]
        digits = digits[2:]
    elif len(digits) == 10:
        years = [1900 + int(digits[:2]), 2000 + int(digits[:2])]
    else:
        return False
    month, day = int(digits[2:4]), int(digits[4:6])
    if day > 60:
        day -= 60  # samordningsnummer
    if not any(_date_ok(year, month, day) for year in years):
        return False
    return luhn(digits)


def us_itin_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) != 9 or digits[0] != "9":
        return False
    group = int(digits[3:5])
    return (50 <= group <= 65 or 70 <= group <= 88 or 90 <= group <= 92 or 94 <= group <= 99) and digits[5:] != "0000"


def aba_routing_valid(value: str) -> bool:
    digits = only_digits(value)
    if len(digits) != 9 or len(set(digits)) == 1:
        return False
    prefix = int(digits[:2])
    if not (prefix <= 12 or 21 <= prefix <= 32 or 61 <= prefix <= 72 or prefix == 80):
        return False
    d = [int(ch) for ch in digits]
    return (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])) % 10 == 0


def us_npi_valid(value: str) -> bool:
    digits = only_digits(value)
    return len(digits) == 10 and digits[0] in "12" and luhn("80840" + digits)


_DEA_FIRST = "ABCDEFGHJKLMPRSTUX"


def us_dea_valid(value: str) -> bool:
    dea = value.upper()
    if not re.fullmatch(rf"[{_DEA_FIRST}][A-Z9]\d{{7}}", dea):
        return False
    d = [int(ch) for ch in dea[2:]]
    return (d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10 == d[6]


_MBI_LETTER = "AC-HJKMNP-RT-Y"
_MBI_RE = re.compile(
    rf"[1-9][{_MBI_LETTER}][{_MBI_LETTER}0-9]\d-?[{_MBI_LETTER}][{_MBI_LETTER}0-9]\d-?[{_MBI_LETTER}]{{2}}\d{{2}}"
)


def us_mbi_valid(value: str) -> bool:
    return bool(_MBI_RE.fullmatch(value.upper()))


_EU_VAT_SHAPES: dict[str, str] = {
    "AT": r"U\d{8}", "BE": r"[01]\d{9}", "BG": r"\d{9,10}", "CY": r"\d{8}[A-Z]", "CZ": r"\d{8,10}", "DE": r"\d{9}",
    "DK": r"\d{8}", "EE": r"\d{9}", "EL": r"\d{9}", "ES": r"[0-9A-Z]\d{7}[0-9A-Z]", "FI": r"\d{8}", "FR": r"[0-9A-Z]{2}\d{9}",
    "HR": r"\d{11}", "HU": r"\d{8}", "IE": r"\d[0-9A-Z+*]\d{5}[A-Z]{1,2}", "IT": r"\d{11}", "LT": r"\d{9}|\d{12}",
    "LU": r"\d{8}", "LV": r"\d{11}", "MT": r"\d{8}", "NL": r"\d{9}B\d{2}", "PL": r"\d{10}", "PT": r"\d{9}", "RO": r"\d{2,10}",
    "SE": r"\d{10}01", "SI": r"\d{8}", "SK": r"\d{10}", "GB": r"\d{9}|\d{12}", "XI": r"\d{9}|\d{12}",
}


def vat_subtype(value: str) -> str | None:
    """The country of a VAT number (with its check where public), or None."""
    compact = re.sub(r"[\s.\-]", "", value).upper()
    if re.fullmatch(r"3\d{13}3", compact):
        return "SA"
    if re.fullmatch(r"100\d{12}", compact):
        return "AE"
    if gstin_valid(compact):
        return "IN"
    country, body = compact[:2], compact[2:]
    shape = _EU_VAT_SHAPES.get(country)
    if not shape or not re.fullmatch(rf"(?:{shape})", body):
        return None
    if country == "DE" and _iso7064_mod11_10(body[:8]) != int(body[8]):
        return None
    if country == "IT" and not luhn(body):
        return None
    if country == "BE" and 97 - int(body[:8]) % 97 != int(body[8:]):
        return None
    if country == "FR" and body[:2].isdigit() and int(body[:2]) != (12 + 3 * (int(body[2:]) % 97)) % 97:
        return None
    return country


# ---------------------------------------------------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class IdRule:
    entity_type: str
    detector: str
    pattern: re.Pattern[str]
    validate: Callable[[str], bool | str | None]  # a subtype string, True, or a falsy value
    context: tuple[str, ...]
    base: float  # without a context word; 0 = reported only with one
    boosted: float
    reasons: tuple[str, ...] = field(default_factory=tuple)
    upper_only_without_context: bool = False


# Digit runs: no digit, letter or joining punctuation directly before or after.
_L = r"(?<![A-Za-z0-9])"
_RA = r"(?![A-Za-z0-9])"
_R = r"(?![A-Za-z0-9]|[\-./]\d)"
_LD = r"(?<![A-Za-z0-9_\-./])"

CONTEXT: dict[str, tuple[str, ...]] = {
    "in_aadhaar": ("aadhaar", "aadhar", "uidai", "uid", "आधार", "enrolment"),
    "in_pan": ("pan", "permanent account", "income tax", "itr", "pan card"),
    "sa_national_id": ("national id", "saudi id", "id number", "identity number", "هوية", "الهوية", "رقم الهوية", "civil registry", "nin", "absher"),
    "sa_iqama": ("iqama", "resident id", "residence id", "residency", "إقامة", "اقامة", "muqeem", "id number", "border number"),
    "kw_civil_id": ("civil id", "civil number", "kuwait id", "paci", "الرقم المدني", "البطاقة المدنية"),
    "qa_qid": ("qid", "qatar id", "qatari id", "residence permit", "البطاقة الشخصية", "id number"),
    "bh_cpr": ("cpr", "bahrain id", "personal number", "الرقم الشخصي", "smartcard"),
    "om_civil_id": ("civil id", "civil number", "oman id", "resident card", "الرقم المدني", "رقم البطاقة"),
    "sg_nric": ("nric", "fin", "ic number", "identity card", "singpass", "nric/fin"),
    "ca_sin": ("sin", "social insurance", "numéro d'assurance sociale", "nas"),
    "br_cpf": ("cpf", "cadastro de pessoas", "contribuinte"),
    "br_cnpj": ("cnpj", "cadastro nacional", "empresa"),
    "au_tfn": ("tfn", "tax file number", "tax file no", "ato"),
    "au_medicare": ("medicare", "medicare card", "irn"),
    "uk_nhs": ("nhs", "nhs number", "nhs no", "health service number"),
    "uk_driving_licence": ("driving licence", "driving license", "driver licence", "driver's licence", "dvla", "licence number", "licence no"),
    "es_dni": ("dni", "nie", "documento nacional", "nif", "número de identidad", "identidad"),
    "it_codice_fiscale": ("codice fiscale", "cod. fisc", "c.f.", "cf", "tessera sanitaria", "fiscal code"),
    "fr_nir": ("nir", "sécurité sociale", "securite sociale", "numéro de sécu", "numero de secu", "insee", "carte vitale", "social security"),
    "de_steuer_id": ("steuer-id", "steuerid", "steuer id", "steueridentifikationsnummer", "identifikationsnummer", "idnr", "tax id", "steuernummer"),
    "nl_bsn": ("bsn", "burgerservicenummer", "sofinummer", "sofi"),
    "pl_pesel": ("pesel",),
    "se_personnummer": ("personnummer", "personnr", "samordningsnummer", "person number"),
    "us_itin": ("itin", "taxpayer identification", "individual taxpayer", "tin"),
    "us_aba_routing": ("routing", "aba", "rtn", "ach", "transit number", "routing number", "wire"),
    "us_passport": ("us passport", "u.s. passport", "united states passport", "usa passport", "american passport"),
    "vat_number": ("vat", "tva", "iva", "btw", "mwst", "ust-id", "ust-idnr", "ust id", "trn", "tax registration", "gstin", "gst", "vat number", "ضريبي", "الرقم الضريبي"),
    "us_npi": ("npi", "national provider", "provider id", "provider number", "prescriber"),
    "us_dea": ("dea", "dea number", "dea registration", "prescriber", "controlled substance"),
    "us_mbi": ("mbi", "medicare beneficiary", "medicare number", "medicare id", "medicare"),
}


def _rule(entity_type: str, detector: str, pattern: str, validate, base: float, boosted: float, *reasons: str, flags: int = 0, upper: bool = False) -> IdRule:
    return IdRule(entity_type, detector, re.compile(pattern, flags), validate, CONTEXT.get(entity_type, ()), base, boosted, reasons, upper)


def _sa_national(value: str) -> bool:
    return saudi_id_valid(value) and only_digits(value)[0] == "1"


def _sa_iqama(value: str) -> bool:
    return saudi_id_valid(value) and only_digits(value)[0] == "2"


RULES: tuple[IdRule, ...] = (
    # India
    _rule("in_aadhaar", "aadhaar_verhoeff", rf"{_LD}(?P<v>[2-9]\d{{3}}([ \-])\d{{4}}\2\d{{4}}){_R}", aadhaar_valid, 0.85, 0.98, "verhoeff"),
    _rule("in_aadhaar", "aadhaar_verhoeff", rf"{_LD}(?P<v>[2-9]\d{{11}}){_R}", aadhaar_valid, 0.0, 0.97, "verhoeff", "context"),
    _rule("in_pan", "india_pan", rf"{_L}(?P<v>[A-Za-z]{{3}}[ABCFGHJLPTabcfghjlpt][A-Za-z]\d{{4}}[A-Za-z]){_RA}", lambda v: in_pan_valid(v.upper()), 0.8, 0.96, "structure", upper=True),
    # Gulf
    _rule("sa_national_id", "saudi_id_luhn", rf"{_LD}(?P<v>1\d{{9}}){_R}", _sa_national, 0.0, 0.96, "luhn", "context"),
    _rule("sa_iqama", "saudi_id_luhn", rf"{_LD}(?P<v>2\d{{9}}){_R}", _sa_iqama, 0.0, 0.96, "luhn", "context"),
    _rule("kw_civil_id", "kuwait_civil_id", rf"{_LD}(?P<v>[23]\d{{11}}){_R}", kuwait_civil_id_valid, 0.0, 0.96, "mod11", "birth_date", "context"),
    _rule("qa_qid", "qatar_qid", rf"{_LD}(?P<v>[23]\d{{10}}){_R}", qatar_qid_valid, 0.0, 0.92, "structure", "context"),
    _rule("bh_cpr", "bahrain_cpr", rf"{_LD}(?P<v>\d{{9}}){_R}", bahrain_cpr_valid, 0.0, 0.9, "structure", "context"),
    _rule("om_civil_id", "oman_civil_id", rf"{_LD}(?P<v>[1-9]\d{{6,8}}){_R}", oman_civil_valid, 0.0, 0.88, "context"),
    # Asia-Pacific and the Americas
    _rule("sg_nric", "nric_checksum", rf"{_L}(?P<v>[STFGMstfgm]\d{{7}}[A-Za-z]){_RA}", sg_nric_valid, 0.92, 0.98, "check_letter", upper=True),
    _rule("ca_sin", "sin_luhn", rf"{_LD}(?P<v>\d{{3}}([ \-]?)\d{{3}}\2\d{{3}}){_R}", ca_sin_valid, 0.0, 0.95, "luhn", "context"),
    _rule("br_cpf", "cpf_mod11", rf"{_LD}(?P<v>\d{{3}}\.\d{{3}}\.\d{{3}}-\d{{2}}){_R}", br_cpf_valid, 0.9, 0.98, "mod11"),
    _rule("br_cpf", "cpf_mod11", rf"{_LD}(?P<v>\d{{11}}){_R}", br_cpf_valid, 0.0, 0.95, "mod11", "context"),
    _rule("br_cnpj", "cnpj_mod11", rf"{_LD}(?P<v>\d{{2}}\.\d{{3}}\.\d{{3}}/\d{{4}}-\d{{2}}){_R}", br_cnpj_valid, 0.9, 0.98, "mod11"),
    _rule("br_cnpj", "cnpj_mod11", rf"{_LD}(?P<v>\d{{14}}){_R}", br_cnpj_valid, 0.0, 0.95, "mod11", "context"),
    _rule("au_tfn", "tfn_weighted", rf"{_LD}(?P<v>\d{{3}}([ \-]?)\d{{3}}\2\d{{2,3}}){_R}", au_tfn_valid, 0.0, 0.95, "mod11", "context"),
    _rule("au_medicare", "medicare_au_weighted", rf"{_LD}(?P<v>[2-6]\d{{3}} \d{{5}} \d(?:[ /]\d)?){_R}", au_medicare_valid, 0.78, 0.97, "mod10"),
    _rule("au_medicare", "medicare_au_weighted", rf"{_LD}(?P<v>[2-6]\d{{9,10}}){_R}", au_medicare_valid, 0.0, 0.95, "mod10", "context"),
    # Europe
    _rule("uk_nhs", "nhs_mod11", rf"{_LD}(?P<v>\d{{3}}([ \-]?)\d{{3}}\2\d{{4}}){_R}", uk_nhs_valid, 0.0, 0.96, "mod11", "context"),
    _rule("uk_driving_licence", "dvla_layout", rf"{_L}(?P<v>[A-Za-z][A-Za-z9]{{4}}\d{{6}}[A-Za-z9]{{2}}\d[A-Za-z]{{2}}){_RA}", uk_driving_licence_valid, 0.85, 0.97, "layout", upper=True),
    _rule("es_dni", "dni_mod23", rf"{_L}(?P<v>\d{{8}}-?[A-Za-z]){_RA}", es_dni_valid, 0.82, 0.97, "check_letter", upper=True),
    _rule("es_dni", "dni_mod23", rf"{_L}(?P<v>[XYZxyz]-?\d{{7}}-?[A-Za-z]){_RA}", es_dni_valid, 0.85, 0.97, "check_letter", upper=True),
    _rule("it_codice_fiscale", "codice_fiscale", rf"{_L}(?P<v>[A-Za-z]{{6}}[0-9LMNPQRSTUVlmnpqrstuv]{{2}}[A-Za-z][0-9LMNPQRSTUVlmnpqrstuv]{{2}}[A-Za-z][0-9LMNPQRSTUVlmnpqrstuv]{{3}}[A-Za-z]){_RA}", it_codice_fiscale_valid, 0.9, 0.98, "check_letter", upper=True),
    _rule("fr_nir", "nir_mod97", rf"{_LD}(?P<v>[12378] ?\d{{2}} ?\d{{2}} ?(?:\d{{2}}|2[ABab]) ?\d{{3}} ?\d{{3}} ?\d{{2}}){_R}", fr_nir_valid, 0.88, 0.98, "mod97"),
    _rule("de_steuer_id", "steuer_id_mod11_10", rf"{_LD}(?P<v>[1-9]\d(?: ?\d{{3}}){{3}}){_R}", de_steuer_id_valid, 0.0, 0.96, "iso7064", "context"),
    _rule("nl_bsn", "bsn_11_proof", rf"{_LD}(?P<v>\d{{4}}\.?\d{{2}}\.?\d{{3}}|\d{{9}}){_R}", nl_bsn_valid, 0.0, 0.95, "11_proof", "context"),
    _rule("pl_pesel", "pesel_weighted", rf"{_LD}(?P<v>\d{{11}}){_R}", pl_pesel_valid, 0.0, 0.96, "weighted", "birth_date", "context"),
    _rule("se_personnummer", "personnummer_luhn", rf"{_LD}(?P<v>(?:18|19|20)?\d{{6}}[\-+]\d{{4}}){_R}", se_personnummer_valid, 0.8, 0.97, "luhn", "birth_date"),
    _rule("se_personnummer", "personnummer_luhn", rf"{_LD}(?P<v>(?:18|19|20)?\d{{10}}){_R}", se_personnummer_valid, 0.0, 0.95, "luhn", "birth_date", "context"),
    # United States
    _rule("us_itin", "itin_rules", rf"{_LD}(?P<v>9\d{{2}}-\d{{2}}-\d{{4}}){_R}", us_itin_valid, 0.82, 0.97, "allocation_rules"),
    _rule("us_itin", "itin_rules", rf"{_LD}(?P<v>9\d{{8}}){_R}", us_itin_valid, 0.0, 0.94, "allocation_rules", "context"),
    _rule("us_aba_routing", "aba_checksum", rf"{_LD}(?P<v>\d{{9}}){_R}", aba_routing_valid, 0.0, 0.94, "checksum", "context"),
    _rule("us_passport", "us_passport_context", rf"{_L}(?P<v>\d{{9}}|[A-Za-z]\d{{8}}){_R}", lambda v: len(set(only_digits(v))) > 1, 0.0, 0.92, "context"),
    _rule("vat_number", "vat_shape", rf"{_L}(?P<v>(?:[A-Za-z]{{2}}[ ]?[0-9A-Za-z+*]{{8,12}}|3\d{{13}}3|100\d{{12}}|\d{{2}}[A-Za-z]{{5}}\d{{4}}[A-Za-z][1-9A-Za-z][Zz][0-9A-Za-z])){_R}", vat_subtype, 0.0, 0.93, "shape", "context"),
    _rule("vat_number", "gstin_checksum", rf"{_L}(?P<v>\d{{2}}[A-Z]{{5}}\d{{4}}[A-Z][1-9A-Z]Z[0-9A-Z]){_R}", gstin_valid, 0.9, 0.97, "base36_check"),
    # Health (US)
    _rule("us_npi", "npi_luhn", rf"{_LD}(?P<v>[12]\d{{9}}){_R}", us_npi_valid, 0.0, 0.95, "luhn_80840", "context"),
    _rule("us_dea", "dea_checksum", rf"{_L}(?P<v>[A-Za-z][A-Za-z9]\d{{7}}){_R}", us_dea_valid, 0.0, 0.97, "checksum", upper=True),
    _rule("us_mbi", "mbi_layout", rf"{_L}(?P<v>[1-9][A-Za-z][A-Za-z0-9]\d-?[A-Za-z][A-Za-z0-9]\d-?[A-Za-z]{{2}}\d{{2}}){_R}", us_mbi_valid, 0.78, 0.97, "layout", upper=True),
)

# Values with no structure of their own: the label comes first, the value right after it.
_MRN_RE = re.compile(
    r"(?i)\b(?:mrn|medical\s+record\s+(?:number|no\.?|num|#)|patient\s+(?:id|number|no\.?|#)|chart\s+(?:number|no\.?|#)|hospital\s+(?:number|no\.?))"
    r"\s*(?:is\s+|[:#=\-]\s*)?(?P<v>[A-Za-z0-9][A-Za-z0-9\-]{4,19})\b"
)
_HEALTH_PLAN_RE = re.compile(
    r"(?i)\b(?:member\s+(?:id|number|no\.?)|subscriber\s+(?:id|number|no\.?)|health\s+plan\s+(?:id|number|no\.?)|"
    r"insurance\s+(?:id|member\s+id|policy\s+(?:number|no\.?)|number)|beneficiary\s+(?:id|number)|policy\s+(?:number|no\.?)\s+for\s+(?:health|medical|dental))"
    r"\s*(?:is\s+|[:#=\-]\s*)?(?P<v>[A-Za-z0-9][A-Za-z0-9\-]{5,19})\b"
)
_ICD10_RE = re.compile(r"(?<![A-Za-z0-9])(?P<v>[A-TV-Z]\d[0-9AB](?:\.[0-9A-TV-Z]{1,4})?)(?![A-Za-z0-9])")
_ICD10_CONTEXT = ("icd", "icd-10", "icd10", "diagnosis", "diagnoses", "diagnosed", "dx", "diagnosis code", "condition code")

IDENTIFIER_TYPES: tuple[str, ...] = tuple(dict.fromkeys([rule.entity_type for rule in RULES] + ["medical_record_number", "health_plan_id", "icd10_code"]))


@dataclass(frozen=True)
class IdFinding:
    entity_type: str
    start: int
    end: int
    confidence: float
    detector: str
    subtype: str | None
    context_hit: bool
    reasons: tuple[str, ...]


def context_near(lowered: str, start: int, end: int, words: tuple[str, ...], *, window: int = 48) -> bool:
    if not words:
        return False
    around = f"{lowered[max(0, start - window) : start]} {lowered[end : end + 24]}"
    for word in words:
        if len(word) <= 3:
            if re.search(rf"(?<![a-z]){re.escape(word)}(?![a-z])", around):
                return True
        elif word in around:
            return True
    return False


def _labelled(text: str, regex: re.Pattern[str], entity_type: str, detector: str, confidence: float, out: list[IdFinding]) -> None:
    for match in regex.finditer(text):
        value = match.group("v")
        if sum(ch.isdigit() for ch in value) < 4:
            continue
        out.append(IdFinding(entity_type, match.start("v"), match.end("v"), confidence, detector, None, True, ("context",)))


def detect_identifiers(text: str, lowered: str | None = None) -> list[IdFinding]:
    """Every identifier in ``text`` (the folded text), with offsets in it. ``lowered`` is ``text.lower()``."""
    low = text.lower() if lowered is None else lowered
    out: list[IdFinding] = []
    for rule in RULES:
        for match in rule.pattern.finditer(text):
            value = match.group("v")
            verdict = rule.validate(value)
            if not verdict:
                continue
            start, end = match.span("v")
            ctx = context_near(low, start, end, rule.context)
            if not ctx and (rule.base <= 0 or (rule.upper_only_without_context and value != value.upper())):
                continue
            confidence = rule.boosted if ctx else rule.base
            subtype = verdict if isinstance(verdict, str) else None
            out.append(IdFinding(rule.entity_type, start, end, confidence, rule.detector, subtype, ctx, rule.reasons))
    _labelled(text, _MRN_RE, "medical_record_number", "mrn_context", 0.9, out)
    _labelled(text, _HEALTH_PLAN_RE, "health_plan_id", "health_plan_context", 0.86, out)
    for match in _ICD10_RE.finditer(text):
        start, end = match.span("v")
        if context_near(low, start, end, _ICD10_CONTEXT, window=40):
            out.append(IdFinding("icd10_code", start, end, 0.8, "icd10_context", None, True, ("context",)))
    return out
