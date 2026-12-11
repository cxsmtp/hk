"""What each validated data type is, by region: its label, how it is checked, the compliance frameworks it matters to,
the POV report category it counts under and the extension's redaction placeholder.

One table, read by the compliance controls (app/services/compliance_packs/controls.py), the POV report
(app/services/pov_report_service.py), the output guardrail's high-risk set, GET /detection/coverage and the guide's list
of supported data types (apps/web/src/lib/guide/topics/data-detection.ts, kept in step by tests).
"""

from __future__ import annotations

from dataclasses import dataclass

from app.services.detection.identifiers import IDENTIFIER_TYPES

# Framework short names, as the packs and the guide write them.
DPDP = "DPDP"  # India Digital Personal Data Protection Act 2023
KSA_PDPL = "KSA PDPL"  # Saudi Personal Data Protection Law
NCA = "NCA ECC"
SAMA = "SAMA CSF"
UAE_PDPL = "UAE PDPL"
GCC_PDPL = "GCC data protection"  # Qatar PDPPL, Kuwait CITRA DPR, Bahrain PDPL, Oman PDPL
GDPR = "GDPR"
UK_GDPR = "UK GDPR"
HIPAA = "HIPAA"
PCI = "PCI DSS"
GLBA = "GLBA"
US_STATE = "US state privacy"
PIPEDA = "PIPEDA"
LGPD = "LGPD"
AU_PRIVACY = "AU Privacy Act"
SG_PDPA = "SG PDPA"

PERSONAL_IDENTIFIERS = "Personal identifiers"
HEALTH = "Health data"
FINANCIAL = "Financial data"
PAYMENT = "Payment cards"


@dataclass(frozen=True)
class DataType:
    id: str
    label: str
    region: str
    check: str
    frameworks: tuple[str, ...]
    pov_category: str
    #: The extension's placeholder category (extension/src/redaction.ts RedactionCategory); "" where it has none.
    redaction: str
    #: Sensitive wherever it appears (blocks or redacts an AI answer, fails QuickScan's data check while uncontrolled).
    high_risk: bool = True


DATA_TYPES: tuple[DataType, ...] = (
    # Global and long-standing
    DataType("credit_card", "Payment card number", "Global", "Luhn and card network prefix", (PCI,), PAYMENT, "CARD"),
    DataType("iban", "IBAN", "Global", "ISO 13616 mod 97 and country length", (GDPR, SAMA, GLBA), FINANCIAL, "IBAN"),
    DataType("passport", "Passport number", "Global", "MRZ check digits, or a passport label", (GDPR, DPDP, UAE_PDPL, KSA_PDPL, US_STATE), PERSONAL_IDENTIFIERS, ""),
    DataType("email", "Email address", "Global", "Address shape", (GDPR, DPDP, UAE_PDPL, KSA_PDPL), "Contact details", "EMAIL", high_risk=False),
    DataType("phone", "Phone number", "Global", "International or national format", (GDPR, DPDP, UAE_PDPL, KSA_PDPL), "Contact details", "PHONE", high_risk=False),
    DataType("date_of_birth", "Date of birth", "Global", "A date after a birth label", (GDPR, HIPAA, DPDP), "Personal data", "", high_risk=False),
    # Gulf
    DataType("emirates_id", "Emirates ID", "UAE", "784 prefix, birth year and Luhn", (UAE_PDPL,), PERSONAL_IDENTIFIERS, "EMIRATES_ID"),
    DataType("sa_national_id", "Saudi national ID", "Saudi Arabia", "10 digits starting 1, Luhn; with a context word", (KSA_PDPL, NCA, SAMA), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("sa_iqama", "Saudi Iqama (resident ID)", "Saudi Arabia", "10 digits starting 2, Luhn; with a context word", (KSA_PDPL, NCA, SAMA), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("kw_civil_id", "Kuwait civil ID", "Kuwait", "Birth date and mod-11 check digit; with a context word", (GCC_PDPL,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("qa_qid", "Qatar ID (QID)", "Qatar", "Century, year and nationality code; with a context word", (GCC_PDPL,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("bh_cpr", "Bahrain CPR", "Bahrain", "Birth year and month; with a context word", (GCC_PDPL,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("om_civil_id", "Oman civil number", "Oman", "7 to 9 digits; with a context word", (GCC_PDPL,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    # India
    DataType("in_aadhaar", "Aadhaar number", "India", "Verhoeff check digit; 4-4-4 groups, or a context word", (DPDP,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("in_pan", "India PAN", "India", "Fixed layout with the holder-type letter", (DPDP,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    # Asia-Pacific
    DataType("sg_nric", "Singapore NRIC / FIN", "Singapore", "Weighted mod-11 check letter", (SG_PDPA,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("au_tfn", "Australia tax file number", "Australia", "Weighted mod 11; with a context word", (AU_PRIVACY,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("au_medicare", "Australia Medicare card number", "Australia", "Weighted mod-10 check digit", (AU_PRIVACY,), HEALTH, "HEALTH_ID"),
    # Americas
    DataType("us_ssn", "US social security number", "United States", "Allocation rules", (US_STATE, GLBA, HIPAA), PERSONAL_IDENTIFIERS, "SSN"),
    DataType("us_itin", "US ITIN", "United States", "9XX and the IRS group ranges", (US_STATE, GLBA), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("us_passport", "US passport number", "United States", "9 digits, or a letter and 8 digits, after 'US passport'", (US_STATE,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("us_aba_routing", "ABA routing number", "United States", "3-7-1 weighted checksum and Federal Reserve prefix; with a context word", (GLBA, PCI), FINANCIAL, "BANK_ROUTING"),
    DataType("ca_sin", "Canada social insurance number", "Canada", "Luhn; with a context word", (PIPEDA,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("br_cpf", "Brazil CPF", "Brazil", "Two mod-11 check digits", (LGPD,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("br_cnpj", "Brazil CNPJ (company)", "Brazil", "Two mod-11 check digits", (LGPD,), FINANCIAL, "TAX_ID", high_risk=False),
    # Europe
    DataType("uk_nino", "UK national insurance number", "United Kingdom", "Prefix and suffix rules", (UK_GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("uk_nhs", "UK NHS number", "United Kingdom", "Weighted mod-11 check digit; with a context word", (UK_GDPR, HIPAA), HEALTH, "HEALTH_ID"),
    DataType("uk_driving_licence", "UK driving licence number", "United Kingdom", "DVLA layout (birth month and day)", (UK_GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("es_dni", "Spain DNI / NIE", "Spain", "Mod-23 check letter", (GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("it_codice_fiscale", "Italy codice fiscale", "Italy", "Odd/even tables, mod-26 check letter", (GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("fr_nir", "France NIR (sécurité sociale)", "France", "Mod-97 key", (GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("de_steuer_id", "Germany Steuer-ID", "Germany", "ISO 7064 MOD 11,10 and digit rule; with a context word", (GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("nl_bsn", "Netherlands BSN", "Netherlands", "11-proof; with a context word", (GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("pl_pesel", "Poland PESEL", "Poland", "Birth date and weighted check digit; with a context word", (GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("se_personnummer", "Sweden personnummer", "Sweden", "Birth date and Luhn", (GDPR,), PERSONAL_IDENTIFIERS, "NATIONAL_ID"),
    DataType("vat_number", "VAT / GST / TRN number", "EU, UK, Gulf, India", "Country shape and check where public (DE, IT, FR, BE, GSTIN); with a context word", (GDPR, KSA_PDPL, DPDP), FINANCIAL, "TAX_ID", high_risk=False),
    # Health (HIPAA)
    DataType("us_npi", "US National Provider Identifier", "United States", "Luhn with the 80840 prefix; with a context word", (HIPAA,), HEALTH, "HEALTH_ID"),
    DataType("us_dea", "DEA registration number", "United States", "DEA checksum; with a context word", (HIPAA,), HEALTH, "HEALTH_ID"),
    DataType("us_mbi", "Medicare beneficiary identifier (MBI)", "United States", "CMS 11-character layout", (HIPAA,), HEALTH, "HEALTH_ID"),
    DataType("medical_record_number", "Medical record number", "Global", "After 'MRN', 'patient ID' or 'medical record number'", (HIPAA, GDPR, DPDP), HEALTH, "HEALTH_ID"),
    DataType("health_plan_id", "Health plan member ID", "Global", "After 'member ID', 'subscriber ID' or 'health plan ID'", (HIPAA,), HEALTH, "HEALTH_ID"),
    DataType("icd10_code", "ICD-10 diagnosis code", "Global", "ICD-10 shape near 'diagnosis', 'ICD' or 'dx'", (HIPAA, GDPR), HEALTH, "HEALTH_ID", high_risk=False),
)

DATA_TYPE_BY_ID: dict[str, DataType] = {item.id: item for item in DATA_TYPES}

#: Identifier types with a POV report category, by exact entity type (before the report's word matching).
POV_CATEGORY_BY_TYPE: dict[str, str] = {item.id: item.pov_category for item in DATA_TYPES if item.id in IDENTIFIER_TYPES}

HIGH_RISK_IDENTIFIER_TYPES: frozenset[str] = frozenset(item.id for item in DATA_TYPES if item.id in IDENTIFIER_TYPES and item.high_risk)
#: Every identifier a client can find and replace in place (all of them: each has a span).
REDACTABLE_IDENTIFIER_TYPES: frozenset[str] = frozenset(IDENTIFIER_TYPES)


def types_for(*frameworks: str) -> tuple[str, ...]:
    """The identifier types that matter to any of these frameworks (the ones only identifiers.py adds)."""
    return tuple(item.id for item in DATA_TYPES if item.id in IDENTIFIER_TYPES and set(item.frameworks) & set(frameworks))


def coverage_by_region() -> list[dict[str, object]]:
    """The supported data types grouped by region, for GET /detection/coverage and the guide."""
    regions: dict[str, list[dict[str, object]]] = {}
    for item in DATA_TYPES:
        regions.setdefault(item.region, []).append(
            {"id": item.id, "label": item.label, "check": item.check, "frameworks": list(item.frameworks)}
        )
    return [{"region": region, "types": types} for region, types in regions.items()]
