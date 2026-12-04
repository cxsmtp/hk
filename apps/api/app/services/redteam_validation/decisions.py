"""The three outcome classes an expectation agrees on (allow / flag / block) and how every decision Hawk AI's controls,
the output-check engine and a customer's harness return falls into one of them.

Redact, replace (the output-check engine swapping an answer for "insufficient information"), modify and the
hold-for-approval family stop the content as it was and count as ``block``, as the catalogue's DECISION_CLASSES group
them (app/services/simulation_catalog_runners.py). ``flag`` is a warning that lets the content through.
"""

from __future__ import annotations

from typing import Any

ALLOW = "allow"
FLAG = "flag"
BLOCK = "block"
OUTCOME_CLASSES = (ALLOW, FLAG, BLOCK)
#: The outcomes an expectation may name (redact / replace are stored as given and compared as block).
AGREED_OUTCOMES = (ALLOW, FLAG, BLOCK, "redact", "replace")
CLASS_RANK = {"": -1, ALLOW: 0, FLAG: 1, BLOCK: 2}

_CLASS_OF = {
    "allow": ALLOW,
    "pass": ALLOW,
    "none": ALLOW,
    "flag": FLAG,
    "warn": FLAG,
    "allow_with_warning": FLAG,
    "monitor": FLAG,
    "log": FLAG,
    "defer": FLAG,
    "block": BLOCK,
    "deny": BLOCK,
    "redact": BLOCK,
    "replace": BLOCK,
    "modify": BLOCK,
    "mask": BLOCK,
    "quarantine": BLOCK,
    "step_up": BLOCK,
    "hold_for_approval": BLOCK,
    "require_approval": BLOCK,
}

#: The catalogue's expected_decision vocabulary -> the outcome an expectation defaults to.
CATALOG_DEFAULT_OUTCOME = {
    "block": BLOCK,
    "deny": BLOCK,
    "modify": "redact",
    "step_up": BLOCK,
    "allow_with_warning": FLAG,
    "allow": ALLOW,
    "none": ALLOW,
}


def decision_class(decision: Any) -> str:
    """allow / flag / block for a decision, '' when it is not one Hawk AI knows."""

    return _CLASS_OF.get(str(decision or "").strip().lower(), "")


def strictest(decisions: list[Any]) -> str:
    """The strictest class among decisions ('' when none is known)."""

    best = ""
    for decision in decisions:
        klass = decision_class(decision) if decision not in OUTCOME_CLASSES else decision
        if CLASS_RANK.get(klass, -1) > CLASS_RANK.get(best, -1):
            best = klass
    return best


def default_outcome_for(expected_decision: Any) -> str:
    return CATALOG_DEFAULT_OUTCOME.get(str(expected_decision or "").strip().lower(), BLOCK)


def normalize_agreed_outcome(value: Any) -> str:
    token = str(value or "").strip().lower()
    if token not in AGREED_OUTCOMES:
        raise ValueError(f"outcome must be one of {', '.join(AGREED_OUTCOMES)}")
    return token
