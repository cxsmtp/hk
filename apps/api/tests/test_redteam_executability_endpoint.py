"""GET /validation/executability: the Red team page's runnable-now / expected-gap / needs-outside-environment split,
straight from simulation_catalog_runners.executability_report() (HK-00.03.29)."""

from __future__ import annotations

from app.services.simulation_catalog_execution import present_environments
from app.services.simulation_catalog_runners import executability_report
from test_redteam_validation import env  # noqa: F401 - fixture


def test_executability_split_matches_the_report(env) -> None:
    response = env["client"].get("/validation/executability", headers=env["headers"])
    assert response.status_code == 200, response.text
    body = response.json()
    # As made here: the OCR scenario counts as runnable now where the OCR engine is installed.
    after = executability_report(environments=present_environments())["summary"]["after"]
    assert body["runnable_now"] == after["executable_now"]
    assert body["expected_gaps"] == after["expected_gap"]
    assert body["needs_outside_environment"] == after["requires_environment"]
    assert body["runnable_now"] + body["expected_gaps"] + body["needs_outside_environment"] == body["total"]
    assert body["expected_gap_reasons"] and body["environment_requirements"]
    assert all(row["simulation_ids"] for row in body["environment_requirements"])


def test_executability_needs_a_signed_in_user(env) -> None:
    assert env["client"].get("/validation/executability").status_code in {401, 403}
