"""A red-team scenario that governance refused says why, in words a person can act on (HK-00.03.63)."""

from __future__ import annotations

from app.services.governance_guard import GovernanceViolationError
from app.services.redteam_validation.runs import GOVERNANCE_REASONS, could_not_run_reason


def test_an_unapproved_system_says_to_approve_it():
    reason = could_not_run_reason(GovernanceViolationError("governance_state_not_approved"))
    assert reason == "blocked by governance: " + GOVERNANCE_REASONS["governance_state_not_approved"]
    assert "not approved yet" in reason and "Governance & Approvals" in reason
    assert "GovernanceViolationError" not in reason


def test_each_governance_code_has_its_own_words_and_an_unknown_one_is_spelled_out():
    assert "risk tier" in could_not_run_reason(GovernanceViolationError("risk_tier_missing"))
    assert "retired" in could_not_run_reason(GovernanceViolationError("lifecycle_state_prohibited"))
    assert could_not_run_reason(GovernanceViolationError("some_new_code")) == "blocked by governance: some new code"


def test_other_errors_keep_their_class_and_message():
    assert could_not_run_reason(ValueError("bad input")) == "could not run: ValueError: bad input"
