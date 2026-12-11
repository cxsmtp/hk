"""National, tax, health and bank identifiers (app/services/detection/identifiers.py): each validator against values
whose check digits are computed here, independently of the module, and against the same values with the check digit
changed; the context rules; the wiring into the DLP engine; and the vectors shared with the extension
(packages/shared/testdata/identifier_vectors.json). Synthetic values only."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.detection import identifiers as ids
from app.services.detection.dlp_engine import scan
from app.services.detection.profile import DEFAULT_PROFILE, ENTITY_TYPES, profile_from_config

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "packages" / "shared" / "testdata" / "identifier_vectors.json").read_text())


# ---- Check digits computed here, from the published algorithms ------------------------------------------------------

def _verhoeff_tables():
    d = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ]
    p = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]]
    perm = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]
    for _ in range(7):
        p.append([perm[x] for x in p[-1]])
    inv = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]
    return d, p, inv


def verhoeff_digit(payload: str) -> str:
    d, p, inv = _verhoeff_tables()
    c = 0
    for i, ch in enumerate(reversed(payload)):
        c = d[c][p[(i + 1) % 8][int(ch)]]
    return str(inv[c])


def luhn_digit(payload: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(payload)):
        n = int(ch) * (2 if i % 2 == 0 else 1)
        total += n - 9 if n > 9 else n
    return str((10 - total % 10) % 10)


def weighted(payload: str, weights) -> int:
    return sum(int(a) * b for a, b in zip(payload, weights))


def kuwait(payload11: str) -> str:
    return payload11 + str(11 - weighted(payload11, (2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)) % 11)


def nric(prefix: str, digits7: str) -> str:
    total = weighted(digits7, (2, 7, 6, 5, 4, 3, 2)) + {"T": 4, "G": 4, "M": 3}.get(prefix, 0)
    table = {"S": "JZIHGFEDCBA", "T": "JZIHGFEDCBA", "F": "XWUTRQPNMLK", "G": "XWUTRQPNMLK", "M": "XWUTRQPNJLK"}[prefix]
    return prefix + digits7 + table[total % 11]


def cpf(payload9: str) -> str:
    def digit(body: str) -> str:
        r = (weighted(body, range(len(body) + 1, 1, -1)) * 10) % 11
        return str(0 if r == 10 else r)

    first = digit(payload9)
    return payload9 + first + digit(payload9 + first)


def cnpj(payload12: str) -> str:
    def digit(body: str, weights) -> str:
        r = weighted(body, weights) % 11
        return str(0 if r < 2 else 11 - r)

    w1 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
    first = digit(payload12, w1)
    return payload12 + first + digit(payload12 + first, (6, *w1))


def tfn(payload8: str) -> str:
    for d in "0123456789":
        if weighted(payload8 + d, (1, 4, 3, 7, 5, 8, 6, 9, 10)) % 11 == 0:
            return payload8 + d
    raise AssertionError("no TFN check digit for this payload")


def medicare_au(payload8: str, issue: str = "1") -> str:
    return payload8 + str(weighted(payload8, (1, 3, 7, 9, 1, 3, 7, 9)) % 10) + issue


def nhs(payload9: str) -> str:
    check = 11 - weighted(payload9, range(10, 1, -1)) % 11
    assert check != 10
    return payload9 + str(0 if check == 11 else check)


def dni(number8: str) -> str:
    return number8 + "TRWAGMYFPDXBNJZSQVHLCKE"[int(number8) % 23]


def nie(prefix: str, number7: str) -> str:
    return prefix + number7 + "TRWAGMYFPDXBNJZSQVHLCKE"[int(str("XYZ".index(prefix)) + number7) % 23]


def codice_fiscale(body15: str) -> str:
    odd = dict(zip("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ", (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23)))
    even = {**{str(i): i for i in range(10)}, **{chr(65 + i): i for i in range(26)}}
    total = sum(odd[c] if i % 2 == 0 else even[c] for i, c in enumerate(body15))
    return body15 + chr(65 + total % 26)


def nir(body13: str) -> str:
    numeric = body13.replace("2A", "19").replace("2B", "18")
    return body13 + f"{97 - int(numeric) % 97:02d}"


def steuer_id(first10: str) -> str:
    product = 10
    for ch in first10:
        s = (int(ch) + product) % 10 or 10
        product = (s * 2) % 11
    check = 11 - product
    return first10 + str(0 if check == 10 else check)


def bsn(payload8: str) -> str:
    for d in "0123456789":
        if (weighted(payload8, range(9, 1, -1)) - int(d)) % 11 == 0:
            return payload8 + d
    raise AssertionError("no BSN check digit for this payload")


def pesel(payload10: str) -> str:
    return payload10 + str((10 - weighted(payload10, (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)) % 10) % 10)


def aba(payload8: str) -> str:
    d = [int(c) for c in payload8]
    partial = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5])
    return payload8 + str((10 - partial % 10) % 10)


def npi(payload9: str) -> str:
    return payload9 + luhn_digit("80840" + payload9)


def dea(letters: str, payload6: str) -> str:
    d = [int(c) for c in payload6]
    return letters + payload6 + str((d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10)


def gstin(body14: str) -> str:
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    total = 0
    for i, c in enumerate(body14):
        prod = chars.index(c) * (2 if i % 2 else 1)
        total += prod // 36 + prod % 36
    return body14 + chars[(36 - total % 36) % 36]


def bump(value: str) -> str:
    """The same value with its last digit (or letter) changed: the check must fail."""
    last = value[-1]
    if last.isdigit():
        return value[:-1] + str((int(last) + 1) % 10)
    return value[:-1] + ("A" if last != "A" else "B")


# Synthetic values, check digits computed above.
AADHAAR = "23456789012" + verhoeff_digit("23456789012")  # gitleaks:allow - synthetic test value
SAUDI_ID = "102345678" + luhn_digit("102345678")
IQAMA = "2" + "34567890"
IQAMA = IQAMA + luhn_digit(IQAMA)
KUWAIT = kuwait("28501150123")
NRIC_S = nric("S", "1234567")
NRIC_T = nric("T", "0123456")
FIN_G = nric("G", "7654321")
FIN_M = nric("M", "2345678")
SIN = "13069254" + luhn_digit("13069254")
CPF = cpf("123456789")
CNPJ = cnpj("112223330001")
TFN = tfn("12345678")
MEDICARE_AU = medicare_au("29501234")
NHS = nhs("943476591")
DNI = dni("12345678")
NIE = nie("X", "1234567")
CF = codice_fiscale("RSSMRA85T10A562")
NIR = nir("1840576451089")
NIR_CORSICA = nir("28402" + "2A" + "004005")
STEUER = steuer_id("8609574271")
BSN = bsn("11122233")
PESEL = pesel("8501150123")
PESEL_2000 = pesel("0221150123")
PERSONNUMMER = "8112189" + "87"
PERSONNUMMER = PERSONNUMMER + luhn_digit(PERSONNUMMER)
ABA = aba("32107654")
NPI = npi("123456789")
DEA = dea("AB", "123456")
GSTIN = gstin("27ABCPE1234F1Z")
MBI = "1EG4TE5MK73"
DE_VAT = "DE" + steuer_id("13654789")[:9]


@pytest.mark.parametrize(
    ("validator", "value"),
    [
        (ids.aadhaar_valid, AADHAAR),
        (ids.saudi_id_valid, SAUDI_ID),
        (ids.saudi_id_valid, IQAMA),
        (ids.kuwait_civil_id_valid, KUWAIT),
        (ids.sg_nric_valid, NRIC_S),
        (ids.sg_nric_valid, NRIC_T),
        (ids.sg_nric_valid, FIN_G),
        (ids.sg_nric_valid, FIN_M),
        (ids.ca_sin_valid, SIN),
        (ids.br_cpf_valid, CPF),
        (ids.br_cnpj_valid, CNPJ),
        (ids.au_tfn_valid, TFN),
        (ids.uk_nhs_valid, NHS),
        (ids.es_dni_valid, DNI),
        (ids.es_dni_valid, NIE),
        (ids.it_codice_fiscale_valid, CF),
        (ids.fr_nir_valid, NIR),
        (ids.fr_nir_valid, NIR_CORSICA),
        (ids.de_steuer_id_valid, STEUER),
        (ids.nl_bsn_valid, BSN),
        (ids.pl_pesel_valid, PESEL),
        (ids.pl_pesel_valid, PESEL_2000),
        (ids.se_personnummer_valid, PERSONNUMMER),
        (ids.aba_routing_valid, ABA),
        (ids.us_npi_valid, NPI),
        (ids.us_dea_valid, DEA),
        (ids.gstin_valid, GSTIN),
    ],
)
def test_validators_accept_computed_values_and_refuse_a_changed_check_digit(validator, value: str) -> None:
    assert validator(value), value
    assert not validator(bump(value)), bump(value)


def test_structure_rules() -> None:
    # Medicare (AU): the 9th digit is the check; the 10th is the card's issue number.
    assert ids.au_medicare_valid(MEDICARE_AU) and not ids.au_medicare_valid(bump(MEDICARE_AU[:9]) + MEDICARE_AU[9])
    assert ids.in_pan_valid("ABCPE1234F") and not ids.in_pan_valid("ABCQE1234F")  # 4th letter is the holder type
    assert ids.qatar_qid_valid("28563412345") and not ids.qatar_qid_valid("18563412345")
    assert ids.bahrain_cpr_valid("850112345") and not ids.bahrain_cpr_valid("851312345")
    assert ids.us_itin_valid("912-70-1234") and not ids.us_itin_valid("912-93-1234") and not ids.us_itin_valid("123-70-1234")
    assert ids.uk_driving_licence_valid("MORGA753116SM9IJ") and not ids.uk_driving_licence_valid("MORGA713116SM9IJ")
    assert ids.us_mbi_valid("1EG4-TE5-MK73") and not ids.us_mbi_valid("1EG4-TS5-MK73")  # S is never used
    assert ids.vat_subtype("300000000000003") == "SA" and ids.vat_subtype("100123456700003") == "AE"
    assert ids.vat_subtype(DE_VAT) == "DE" and ids.vat_subtype(bump(DE_VAT)) is None
    assert ids.vat_subtype(GSTIN) == "IN"
    assert ids.vat_subtype("NL123456789B01") == "NL" and ids.vat_subtype("ZZ123456789") is None
    # Kuwait: a date that does not exist fails even with the right mod-11 digit.
    assert not ids.kuwait_civil_id_valid(kuwait("28502300123"))
    # PESEL: the century is in the month (21-32 is 2000-2099); 13 is no month.
    assert not ids.pl_pesel_valid(pesel("8513150123"))
    # A repeated digit is not an identifier.
    assert not ids.saudi_id_valid("1000000000") and not ids.br_cpf_valid("11111111111")


def _found(text: str, profile=DEFAULT_PROFILE) -> set[str]:
    return {f.entity_type for f in scan(text, profile=profile).reportable()}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"Aadhaar: {AADHAAR}", "in_aadhaar"),
        (f"card {AADHAAR[:4]} {AADHAAR[4:8]} {AADHAAR[8:]} on file", "in_aadhaar"),
        ("PAN ABCPE1234F for the ITR", "in_pan"),
        (f"National ID {SAUDI_ID}", "sa_national_id"),
        (f"رقم الهوية {SAUDI_ID}", "sa_national_id"),
        (f"Iqama number {IQAMA}", "sa_iqama"),
        (f"Civil ID: {KUWAIT}", "kw_civil_id"),
        ("QID 28563412345", "qa_qid"),
        ("CPR 850112345", "bh_cpr"),
        ("Oman civil number 12345678", "om_civil_id"),
        (f"NRIC {NRIC_S}", "sg_nric"),
        (f"applicant {FIN_M} attached", "sg_nric"),
        (f"SIN {SIN[:3]} {SIN[3:6]} {SIN[6:]}", "ca_sin"),
        (f"cliente {CPF[:3]}.{CPF[3:6]}.{CPF[6:9]}-{CPF[9:]}", "br_cpf"),
        (f"{CNPJ[:2]}.{CNPJ[2:5]}.{CNPJ[5:8]}/{CNPJ[8:12]}-{CNPJ[12:]}", "br_cnpj"),
        (f"TFN {TFN}", "au_tfn"),
        (f"{MEDICARE_AU[:4]} {MEDICARE_AU[4:9]} {MEDICARE_AU[9]}", "au_medicare"),
        (f"NHS number {NHS[:3]} {NHS[3:6]} {NHS[6:]}", "uk_nhs"),
        ("licence MORGA753116SM9IJ", "uk_driving_licence"),
        (f"DNI {DNI}", "es_dni"),
        (f"titular {NIE}", "es_dni"),
        (f"{CF}", "it_codice_fiscale"),
        (f"NIR {NIR[0]} {NIR[1:3]} {NIR[3:5]} {NIR[5:7]} {NIR[7:10]} {NIR[10:13]} {NIR[13:]}", "fr_nir"),
        (f"Steuer-ID {STEUER}", "de_steuer_id"),
        (f"BSN {BSN}", "nl_bsn"),
        (f"PESEL {PESEL}", "pl_pesel"),
        (f"{PERSONNUMMER[:6]}-{PERSONNUMMER[6:]}", "se_personnummer"),
        ("ITIN 912-70-1234", "us_itin"),
        (f"routing number {ABA}", "us_aba_routing"),
        ("US passport 123456789", "us_passport"),
        (f"VAT {DE_VAT}", "vat_number"),
        (f"supplier {GSTIN}", "vat_number"),
        (f"NPI {NPI}", "us_npi"),
        (f"DEA {DEA}", "us_dea"),
        (f"MBI {MBI}", "us_mbi"),
        ("MRN: 00482913", "medical_record_number"),
        ("Member ID: XJH448812931", "health_plan_id"),
        ("Diagnosis: E11.9 and I10", "icd10_code"),
    ],
)
def test_engine_finds_each_identifier(text: str, expected: str) -> None:
    assert expected in _found(text), text


@pytest.mark.parametrize(
    "text",
    [
        f"order {SAUDI_ID} shipped",  # a bare 10-digit run needs a context word
        f"ticket {NHS}",
        f"invoice {ABA}",
        f"ref {BSN}",
        f"call 0{TFN}",
        f"Aadhaar: {bump(AADHAAR)}",  # wrong Verhoeff digit
        f"National ID {bump(SAUDI_ID)}",
        f"NRIC {bump(NRIC_S)}",
        f"DNI {bump(DNI)}",
        f"{bump(CF)}",
        f"cliente {CPF[:3]}.{CPF[3:6]}.{CPF[6:9]}-{bump(CPF)[9:]}",
        "abcpe1234f is a lowercase token",  # lower case without a context word
        "Version E11.9 of the firmware",  # an ICD-10 shape needs a diagnosis word
        "timestamp 1733824800 in the log",
        f"DEA {bump(DEA)}",
    ],
)
def test_engine_skips_invalid_and_context_free_values(text: str) -> None:
    assert not (_found(text) & set(ids.IDENTIFIER_TYPES)), text


def test_identifier_types_are_toggleable_sensitive_and_switch_off() -> None:
    for entity_type in ids.IDENTIFIER_TYPES:
        assert entity_type in ENTITY_TYPES
        assert entity_type in DEFAULT_PROFILE.sensitive_types
    off = profile_from_config({"dlp": {"categories": {"in_aadhaar": False}}})
    assert "in_aadhaar" not in _found(f"Aadhaar: {AADHAAR}", off)


def test_an_identifier_never_comes_back_as_a_phone_number() -> None:
    found = scan(f"Iqama number {IQAMA}", profile=DEFAULT_PROFILE).reportable()
    assert [f.entity_type for f in found] == ["sa_iqama"]


def test_shared_vectors_agree_with_the_server() -> None:
    for case in VECTORS["cases"]:
        found = sorted(_found(case["text"]) & set(ids.IDENTIFIER_TYPES))
        assert found == sorted(case["expected"]), case["name"]


def test_shared_vectors_cover_every_identifier_type() -> None:
    covered = {t for case in VECTORS["cases"] for t in case["expected"]}
    assert covered == set(ids.IDENTIFIER_TYPES)
    assert any(not case["expected"] for case in VECTORS["cases"])
