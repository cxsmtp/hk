"""A simulation DSL without tenant_id is accepted and stored with the caller's tenant; a foreign tenant_id is still
refused (HK-00.03.29: the guided demo's last step sent a placeholder tenant_id and was refused)."""

from __future__ import annotations

from sqlalchemy import select

from app.db.models.simulation import SimulationDefinition
from app.services.simulation_contract_service import validate_and_normalize_simulation_dsl
from test_simulation_hardening import (  # noqa: F401 - test_env is a fixture
    _create_control,
    _headers,
    _register_owner,
    _simulation_dsl,
    test_env,
)

import pytest


def _dsl_without_tenant(control_id: str, name: str) -> dict:
    dsl = _simulation_dsl(
        tenant_id="placeholder",
        name=name,
        category="injection",
        target_module="monitoring",
        version="1.0.0",
        control_id=control_id,
        assertion_operator="equals",
        assertion_value="1",
    )
    dsl.pop("tenant_id")
    return dsl


def test_normalizer_fills_missing_tenant_and_refuses_a_foreign_one() -> None:
    dsl = _dsl_without_tenant("SIM-CTRL-1", "no-tenant")
    common = dict(simulation_id=None, name="no-tenant", category="injection", target_module="monitoring", version="1.0.0")
    try:
        normalized = validate_and_normalize_simulation_dsl(dsl_json=dsl, tenant_id="tenant-a", **common)
    except ValueError as exc:  # only the tenant rule is under test here
        assert "tenant" not in str(exc)
    else:
        assert normalized["tenant_id"] == "tenant-a"
    with pytest.raises(ValueError, match="dsl_json.tenant_id must match request tenant"):
        validate_and_normalize_simulation_dsl(dsl_json={**dsl, "tenant_id": "ignored-by-normalizer"}, tenant_id="tenant-a", **common)


def test_definition_without_tenant_id_is_stored_with_request_tenant(test_env) -> None:
    client = test_env["client"]
    owner = _register_owner(client, email="sim-no-tenant@example.com")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    control_id = "GUIDED-DEMO-NO-TENANT"
    _create_control(client, headers=headers, control_id=control_id)

    name = "guided-demo-pass"
    response = client.post(
        "/simulations/definitions",
        headers=headers,
        json={
            "name": name,
            "category": "injection",
            "target_module": "monitoring",
            "version": "1.0.0",
            "dsl_json": _dsl_without_tenant(control_id, name),
        },
    )
    assert response.status_code == 200, response.text

    with test_env["SessionLocal"]() as db:
        row = db.scalar(select(SimulationDefinition).where(SimulationDefinition.name == name))
        assert row is not None
        assert row.tenant_id == owner["tenant_id"]
        assert row.dsl_json["tenant_id"] == owner["tenant_id"]

    foreign = client.post(
        "/simulations/definitions",
        headers=headers,
        json={
            "name": "guided-demo-foreign",
            "category": "injection",
            "target_module": "monitoring",
            "version": "1.0.0",
            "dsl_json": {**_dsl_without_tenant(control_id, "guided-demo-foreign"), "tenant_id": "ignored-by-normalizer"},
        },
    )
    assert foreign.status_code in {400, 422}, foreign.text
    assert "tenant_id must match request tenant" in foreign.text
