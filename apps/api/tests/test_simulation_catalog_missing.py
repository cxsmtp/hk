"""A server without the red-team catalog (simulation_catalog/, an image once built without it) answers the validation
pages with a plain sentence and 503, never a 500 or the folder's path inside the container (D-001, D-016)."""

from __future__ import annotations

import pytest

from app.services import simulation_catalog_runners, simulation_catalog_source
from app.services.redteam_validation import expectations as matrix
from test_redteam_validation import env  # noqa: F401 - fixture


@pytest.fixture()
def no_catalog(tmp_path, monkeypatch):
    missing = tmp_path / "workspace" / "simulation_catalog"
    monkeypatch.setattr(simulation_catalog_source, "_catalog_dir", lambda: missing)
    matrix._catalogue.cache_clear()
    simulation_catalog_runners.catalog_runners.cache_clear()
    yield missing
    matrix._catalogue.cache_clear()
    simulation_catalog_runners.catalog_runners.cache_clear()


def _assert_plain(response, missing) -> None:
    assert response.status_code == 503, response.text
    detail = response.json()["detail"]
    assert detail["code"] == "simulation_catalog_missing"
    assert "catalog is not installed" in detail["message"]
    assert str(missing) not in response.text
    assert "/workspace" not in response.text
    assert "simulation_catalog_directory_missing" not in response.text


def test_the_loader_names_no_path_in_its_message(no_catalog) -> None:
    with pytest.raises(simulation_catalog_source.SimulationCatalogMissing) as raised:
        simulation_catalog_source.load_simulation_catalog_entries()
    assert str(no_catalog) not in str(raised.value)
    assert raised.value.path == no_catalog
    # Still a ValueError, for the callers that catch one.
    assert isinstance(raised.value, ValueError)


def test_packs_and_executability_answer_503_with_a_plain_message(env, no_catalog) -> None:
    client, headers = env["client"], env["headers"]
    _assert_plain(client.get("/validation/packs", headers=headers), no_catalog)
    _assert_plain(client.get("/validation/executability", headers=headers), no_catalog)


def test_a_run_without_the_catalog_is_refused_plainly(env, no_catalog) -> None:
    response = env["client"].post(
        "/validation/runs",
        headers=env["headers"],
        json={"ai_system_id": env["ai_system_id"], "pack": {"pack": "output_controls"}},
    )
    _assert_plain(response, no_catalog)


def test_catalog_coverage_answers_503_with_a_plain_message(env, no_catalog) -> None:
    response = env["client"].get("/simulation-policies/catalog/coverage", headers=env["headers"])
    _assert_plain(response, no_catalog)
