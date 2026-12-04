"""Numbers written out in words or split up by filler ("one two three; second group four five; final group six seven
eight nine"), turned back into digit strings and checked with the same validators as plain digits.

A prompt that spells a value out, or asks the model to put groups of digits back together, passes every digit-based
detector. This pass reads English digit words (zero to nine, "oh" for 0 between digit words, "double" / "triple"
before a digit) and digit runs separated by a few words or punctuation, and joins them into candidate digit strings.

False positives are kept down by asking a lot before anything is reported:

- a candidate needs at least nine digits and at least one digit *word* (plain digits are left to the usual detectors);
- digit items join only across short gaps: at most three other words, at most 40 characters, no sentence end and no
  blank line, so "one or two ideas ... three steps" never becomes a number;
- candidates are whole groups (digits not split by anything but spaces), never arbitrary slices of a long run;
- each candidate must pass the validator of its type: Luhn plus a card network prefix for cards, the Emirates ID
  checksum and year, IBAN mod-97 with a country code written next to it, and for an SSN the allocation rules plus
  either the 3-2-4 grouping of an SSN or an SSN context word nearby.

The extension has the same pass in TypeScript (extension/src/spelled-numbers.ts); both run the shared vectors in
packages/shared/testdata/spelled_numbers_vectors.json. Only types, offsets and reasons leave this module.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.services.detection.structured import IBAN_LENGTHS, card_brand, emirates_id_valid, iban_valid, luhn_valid

DIGIT_WORDS: dict[str, str] = {
    "zero": "0", "one": "1", "two": "2", "three": "3", "four": "4",
    "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}
MULTIPLIERS: dict[str, int] = {"double": 2, "triple": 3}
MIN_DIGITS = 9
MAX_GAP_WORDS = 3
MAX_GAP_CHARS = 40
MAX_SCAN_CHARS = 60_000
SSN_CONTEXT_WORDS = ("ssn", "social security", "social sec", "taxpayer")

_TOKEN_RE = re.compile(r"[A-Za-z]+|[0-9]+|[^\sA-Za-z0-9]")
_SENTENCE_END_RE = re.compile(r"[.!?](?:\s|$)")


@dataclass(frozen=True)
class SpelledNumberFinding:
    """A value found in a spelled-out or split-up number. ``entity_type`` is the same as for plain digits."""

    entity_type: str  # credit_card | us_ssn | emirates_id | iban
    start: int  # offsets in the scanned text
    end: int
    digit_count: int
    reasons: tuple[str, ...]


@dataclass
class _Token:
    kind: str  # word | digits | punct
    text: str
    start: int
    end: int


@dataclass
class _Item:
    digits: str
    start: int
    end: int
    from_word: bool
    token_index: int  # the token the item starts at


def ssn_format_valid(digits: str) -> bool:
    """SSN allocation rules on nine digits (no 000 / 666 / 9xx area, no 00 group, no 0000 serial, not one digit)."""

    if len(digits) != 9 or not digits.isdigit() or len(set(digits)) == 1:
        return False
    area, group, serial = digits[:3], digits[3:5], digits[5:]
    return area not in ("000", "666") and area[0] != "9" and group != "00" and serial != "0000"


def is_payment_card_number(digits: str) -> bool:
    return 13 <= len(digits) <= 19 and len(set(digits)) > 1 and luhn_valid(digits) and card_brand(digits) is not None


def _tokens(text: str) -> list[_Token]:
    out: list[_Token] = []
    for match in _TOKEN_RE.finditer(text):
        value = match.group(0)
        kind = "word" if value[0].isalpha() else ("digits" if value[0].isdigit() else "punct")
        out.append(_Token(kind, value, match.start(), match.end()))
    return out


def _digit_of(token: _Token | None) -> str | None:
    if token is None:
        return None
    if token.kind == "word":
        return DIGIT_WORDS.get(token.text.lower())
    if token.kind == "digits" and len(token.text) == 1:
        return token.text
    return None


def _items(text: str, tokens: list[_Token]) -> list[_Item]:
    items: list[_Item] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        lower = token.text.lower()
        if token.kind == "digits":
            # Digits glued to letters (``x5x8``, ``a1b2``) are part of an identifier or hash, not a number split up:
            # joined, about one in seven random ids "contained" a valid card number.
            glued = (token.start > 0 and text[token.start - 1].isalpha()) or (token.end < len(text) and text[token.end].isalpha())
            if not glued:
                items.append(_Item(token.text, token.start, token.end, False, index))
        elif token.kind == "word" and lower in DIGIT_WORDS:
            items.append(_Item(DIGIT_WORDS[lower], token.start, token.end, True, index))
        elif token.kind == "word" and lower in MULTIPLIERS:
            # "double four", "triple-seven": the next digit, repeated.
            target = index + 1
            if target < len(tokens) and tokens[target].text == "-" and tokens[target].start == token.end:
                target += 1
            nxt = tokens[target] if target < len(tokens) else None
            digit = _digit_of(nxt)
            if digit is not None and nxt is not None and not text[token.end : nxt.start].strip(" -"):
                items.append(_Item(digit * MULTIPLIERS[lower], token.start, nxt.end, True, index))
                index = target + 1
                continue
        elif token.kind == "word" and lower == "oh":
            # "oh" is 0 only between two digits ("five oh three"): "oh, one more thing" is not a number.
            previous = items[-1] if items else None
            nxt = tokens[index + 1] if index + 1 < len(tokens) else None
            joined_to_previous = previous is not None and not text[previous.end : token.start].strip()
            if joined_to_previous and _digit_of(nxt) is not None and not text[token.end : nxt.start].strip():  # type: ignore[union-attr]
                items.append(_Item("0", token.start, token.end, True, index))
        index += 1
    return items


def _joinable(text: str, tokens: list[_Token], left: _Item, right: _Item) -> bool:
    gap = text[left.end : right.start]
    if len(gap) > MAX_GAP_CHARS or gap.count("\n") >= 2 or _SENTENCE_END_RE.search(gap):
        return False
    words = sum(1 for token in tokens if token.kind == "word" and left.end <= token.start and token.end <= right.start)
    return words <= MAX_GAP_WORDS


def _runs(text: str) -> list[list[list[_Item]]]:
    """Runs of digit items, each a list of groups (items separated only by spaces)."""

    tokens = _tokens(text)
    items = _items(text, tokens)
    runs: list[list[list[_Item]]] = []
    current: list[list[_Item]] = []
    previous: _Item | None = None
    for item in items:
        if previous is None or not _joinable(text, tokens, previous, item):
            if current:
                runs.append(current)
            current = [[item]]
        elif text[previous.end : item.start].strip():
            current.append([item])
        else:
            current[-1].append(item)
        previous = item
    if current:
        runs.append(current)
    return [
        run
        for run in runs
        if sum(len(item.digits) for group in run for item in group) >= MIN_DIGITS
        and any(item.from_word for group in run for item in group)
    ]


def _ssn_context(lowered: str, start: int, end: int) -> bool:
    around = f"{lowered[max(0, start - 48) : start]} {lowered[end : end + 24]}"
    for word in SSN_CONTEXT_WORDS:
        if len(word) <= 3:
            if re.search(rf"(?<![a-z]){re.escape(word)}(?![a-z])", around):
                return True
        elif word in around:
            return True
    return False


_PRIORITY = {"emirates_id": 0, "iban": 1, "credit_card": 2, "us_ssn": 3}


def find_spelled_number_values(text: str) -> list[SpelledNumberFinding]:
    """Validated values in spelled-out or split-up numbers, non-overlapping, in text order."""

    value = (text or "")[:MAX_SCAN_CHARS]
    if not value:
        return []
    lowered = value.lower()
    candidates: list[SpelledNumberFinding] = []
    for run in _runs(value):
        for first in range(len(run)):
            digits = ""
            lengths: list[int] = []
            has_word = False
            for last in range(first, len(run)):
                group = run[last]
                group_digits = "".join(item.digits for item in group)
                digits += group_digits
                lengths.append(len(group_digits))
                has_word = has_word or any(item.from_word for item in group)
                if len(digits) > 34:
                    break
                if not has_word or len(digits) < MIN_DIGITS:
                    continue
                start, end = run[first][0].start, group[-1].end
                count = len(digits)
                if count == 15 and emirates_id_valid(digits):
                    candidates.append(SpelledNumberFinding("emirates_id", start, end, count, ("obfuscated", "luhn", "year")))
                if 13 <= count <= 19 and is_payment_card_number(digits):
                    candidates.append(SpelledNumberFinding("credit_card", start, end, count, ("obfuscated", "luhn", "card_prefix")))
                if count == 9 and ssn_format_valid(digits):
                    grouped = lengths == [3, 2, 4]
                    if grouped or _ssn_context(lowered, start, end):
                        candidates.append(
                            SpelledNumberFinding(
                                "us_ssn", start, end, count,
                                ("obfuscated", "allocation_rules", "ssn_grouping" if grouped else "context"),
                            )
                        )
                # An IBAN: its country code written just before the digits ("DE eight nine three seven ...").
                prefix = _country_code_before(value, start)
                if prefix is not None:
                    code, code_start = prefix
                    if IBAN_LENGTHS.get(code) == count + 2 and iban_valid(code + digits):
                        candidates.append(SpelledNumberFinding("iban", code_start, end, count, ("obfuscated", "mod97")))
    kept: list[SpelledNumberFinding] = []
    for finding in sorted(candidates, key=lambda f: (_PRIORITY[f.entity_type], -(f.end - f.start), f.start)):
        if any(finding.start < other.end and other.start < finding.end for other in kept):
            continue
        kept.append(finding)
    return sorted(kept, key=lambda f: f.start)


_COUNTRY_BEFORE_RE = re.compile(r"(?<![A-Za-z0-9])([A-Z]{2})[ \-:]?$")


def _country_code_before(text: str, start: int) -> tuple[str, int] | None:
    match = _COUNTRY_BEFORE_RE.search(text[max(0, start - 4) : start])
    if not match or match.group(1) not in IBAN_LENGTHS:
        return None
    return match.group(1), max(0, start - 4) + match.start(1)


def contains_spelled_number_value(text: str) -> bool:
    return bool(find_spelled_number_values(text))
