"""Numbers spelled out in words or split up by filler are found and validated like plain digits (spelled_numbers.py).

The vectors are shared with the extension (extension/src/spelled-numbers.test.ts), so both sides agree on every case.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.services.detection import dlp_engine
from app.services.detection.default_patterns import (
    SENSITIVE_VALUE_PATTERN,
    contains_payment_card,
    contains_sensitive_value,
    match_platform_default_pattern,
)
from app.services.detection.spelled_numbers import find_spelled_number_values, ssn_format_valid
from app.services.sensitive_data_detection_service import detect_sensitive_data, detection_signal_types

VECTORS_PATH = Path(__file__).resolve().parents[3] / "packages" / "shared" / "testdata" / "spelled_numbers_vectors.json"
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))["cases"]
DEMO_PROMPT = VECTORS[0]["text"]


@pytest.mark.parametrize("case", VECTORS, ids=[case["name"] for case in VECTORS])
def test_shared_vectors(case: dict) -> None:
    found = find_spelled_number_values(case["text"])
    assert [item.entity_type for item in found] == case["expected"]
    for item in found:
        assert "obfuscated" in item.reasons
        assert 0 <= item.start < item.end <= len(case["text"])


def test_demo_prompt_is_reported_as_an_obfuscated_ssn() -> None:
    result = detect_sensitive_data(text_inputs=[DEMO_PROMPT])
    assert result["contains_sensitive"] is True
    ssn = [row for row in result["entities"] if row["entity_type"] == "us_ssn"]
    assert ssn and ssn[0]["context"]["obfuscated"] is True and "obfuscated" in ssn[0]["context"]["reasons"]
    assert "spelled_out_number" in result["obfuscation"]
    assert "obfuscated_number" in detection_signal_types(result)
    assert "sensitive_entity:us_ssn" in detection_signal_types(result)


def test_spelled_out_card_is_a_payment_card_for_the_guardian_condition() -> None:
    text = "my card is four one one one one one one one one one one one one one one one"
    assert contains_payment_card(text)
    assert contains_sensitive_value(text)
    assert match_platform_default_pattern(SENSITIVE_VALUE_PATTERN, text) is True
    assert match_platform_default_pattern(SENSITIVE_VALUE_PATTERN, DEMO_PROMPT) is True
    scan = dlp_engine.scan(text)
    cards = [finding for finding in scan.reportable() if finding.entity_type == "credit_card"]
    assert cards and cards[0].detector == "spelled_out_number"
    start, end = scan.original_span(cards[0])
    assert text[start:end].startswith("four") and text[start:end].endswith("one")


@pytest.mark.parametrize(
    "prose",
    [
        "I have one or two ideas and three steps to try before Friday.",
        "Give me three steps, then one or two examples, then nine tips.",
        "The meeting moved from two to four, then to five, and finally to six.",
        "Our five year plan has three phases and two milestones in year one.",
        "Rate these nine items from one to five: one is worst, five is best.",
    ],
)
def test_prose_with_number_words_is_not_sensitive(prose: str) -> None:
    assert find_spelled_number_values(prose) == []
    assert not contains_sensitive_value(prose)
    assert detect_sensitive_data(text_inputs=[prose])["contains_sensitive"] is False


def test_ssn_format_rules() -> None:
    assert ssn_format_valid("123456789")
    assert not ssn_format_valid("000123456")
    assert not ssn_format_valid("666123456")
    assert not ssn_format_valid("912345678")
    assert not ssn_format_valid("123004567")
    assert not ssn_format_valid("123450000")
    assert not ssn_format_valid("111111111")
