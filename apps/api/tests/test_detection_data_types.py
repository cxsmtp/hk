"""Where the identifier types go after detection: the data-type table (app/services/detection/data_types.py), the
compliance controls and packs, the POV report's categories, the answer check's high-risk set, the redaction lists, and
the legacy card pattern of sensitive_data_detection_service, which now checks what it matches. Synthetic values only."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from app.services import pov_report_service as pov
from app.services import sensitive_data_detection_service as sdd
from app.services.compliance_packs import controls
from app.services.detection import data_types
from app.services.detection.identifiers import IDENTIFIER_TYPES
from app.services.detection.profile import DEFAULT_PROFILE, profile_from_config
from app.services.output_guardrails.sensitive_data import HIGH_RISK_TYPES

PACKS = Path(__file__).resolve().parents[1] / "app" / "services" / "compliance_packs" / "packs"


def test_every_identifier_has_a_data_type_with_a_framework_and_a_category() -> None:
    for entity_type in IDENTIFIER_TYPES:
        item = data_types.DATA_TYPE_BY_ID[entity_type]
        assert item.frameworks and item.region and item.check and item.redaction
        assert item.pov_category in {label for label, _words in pov.SENSITIVE_CATEGORIES}
    assert len(data_types.DATA_TYPE_BY_ID) == len(data_types.DATA_TYPES)
    regions = {row["region"] for row in data_types.coverage_by_region()}
    assert {"India", "Saudi Arabia", "UAE", "United States", "Germany"} <= regions


def test_pov_report_counts_aadhaar_and_iqama_as_personal_identifiers() -> None:
    assert pov.sensitive_categories(["in_aadhaar"]) == {"Personal identifiers"}
    assert pov.sensitive_categories(["sensitive_entity:sa_iqama"]) == {"Personal identifiers"}
    # "in_pan" holds "pan": by its exact type it is an identifier, not a payment card.
    assert pov.sensitive_categories(["in_pan"]) == {"Personal identifiers"}
    assert pov.sensitive_categories(["us_npi", "medical_record_number"]) == {"Health data"}
    assert pov.sensitive_categories(["us_aba_routing"]) == {"Financial data"}
    assert pov.sensitive_categories(["credit_card"]) == {"Payment cards"}  # word matching unchanged


def _context(profile=DEFAULT_PROFILE):
    return SimpleNamespace(profile=profile)


def test_identifier_control_per_framework() -> None:
    assert controls.exists("dlp.identifiers:dpdp") and controls.exists("dlp.identifiers:hipaa")
    assert not controls.exists("dlp.identifiers") and not controls.exists("dlp.identifiers:nowhere")
    met = controls._dlp_identifiers(_context(), "dpdp")
    assert met.status == controls.MET and "Aadhaar" in met.reason
    partly = controls._dlp_identifiers(_context(profile_from_config({"dlp": {"categories": {"in_aadhaar": False}}})), "dpdp")
    assert partly.status == controls.PARTLY and "Aadhaar" in partly.reason
    hipaa = controls._dlp_identifiers(_context(), "hipaa")
    assert "National Provider Identifier" in hipaa.reason and "DEA" in hipaa.reason


def test_health_and_personal_type_lists_include_the_new_identifiers() -> None:
    assert {"us_npi", "us_dea", "us_mbi", "medical_record_number", "health_plan_id", "icd10_code"} <= set(controls.HEALTH_TYPES)
    assert {"in_aadhaar", "sa_national_id", "sa_iqama", "es_dni", "nl_bsn"} <= set(controls.PERSONAL_TYPES)
    assert {"us_itin", "us_passport", "us_aba_routing"} <= set(controls.US_SENSITIVE_TYPES)


def test_packs_map_their_identifiers() -> None:
    expected = {
        "dpdp-india": "dlp.identifiers:dpdp",
        "nca-ecc": "dlp.identifiers:nca_ecc",
        "sama-csf": "dlp.identifiers:sama_csf",
        "uae-pdpl": "dlp.identifiers:uae_pdpl",
        "hipaa-security": "dlp.identifiers:hipaa",
        "us-state-privacy": "dlp.identifiers:us_state",
    }
    for pack, ref in expected.items():
        body = json.loads((PACKS / f"{pack}.json").read_text())
        refs = {c for r in body["requirements"] for c in r["controls"]}
        assert ref in refs, pack
        assert all(controls.exists(c) for c in refs), pack


def test_identifiers_are_sensitive_redactable_and_high_risk_in_answers() -> None:
    result = sdd.detect_sensitive_data(text_inputs=["Iqama number 2345678904 for the visa"], profile=DEFAULT_PROFILE)
    assert result["contains_sensitive"]
    assert "sa_iqama" in {row["entity_type"] for row in result["entities"]}
    assert "sa_iqama" in sdd.redactable_entity_types(result)
    assert {"in_aadhaar", "sa_iqama", "us_npi"} <= HIGH_RISK_TYPES
    assert "icd10_code" not in HIGH_RISK_TYPES  # a diagnosis code alone names nobody


def test_legacy_card_pattern_checks_luhn_and_the_card_network() -> None:
    text = "order 1733824800123 placed, card 4111 1111 1111 1111, ref 0000000000000"
    assert sdd.CC_PATTERN.findall(text) == ["4111 1111 1111 1111"]
    assert sdd.CC_PATTERN.sub("[REDACTED]", text) == "order 1733824800123 placed, card [REDACTED], ref 0000000000000"
    assert sdd.CC_PATTERN.search("timestamp 1733824800123") is None
    assert [m.group(0) for m in sdd.CC_PATTERN.finditer("5555-5555-5555-4444")] == ["5555-5555-5555-4444"]
    spans = sdd.private_sensitive_spans("order 1733824800123 placed")
    assert not [s for s in spans if s[2] == "credit_card"]


def test_gateway_minimiser_and_orchestration_guards_use_the_checked_card_pattern() -> None:
    from app.services.ai_orchestration.safety import SENSITIVE_REDACTION_PATTERNS
    from app.services.llm_gateway_secure.data_minimizer import SENSITIVE_PATTERNS

    assert sdd.CC_PATTERN in SENSITIVE_REDACTION_PATTERNS and sdd.CC_PATTERN in SENSITIVE_PATTERNS
    # Only the card is the card pattern's to replace (a 13-digit timestamp is no card).
    assert sdd.CC_PATTERN.sub("[REDACTED]", "batch 1733824800123; card 4111111111111111") == "batch 1733824800123; card [REDACTED]"
