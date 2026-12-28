"""The console's "Run first safe test" path on a fresh tenant: seed the safe pack, use the sample target, run, and get
an executed run with steps, a decision and evidence. Also the parallel-run slot accounting a burst of clicks hit."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

import pytest

from app.db.models.ai_system import AISystem
from app.db.models.audit import AuditLog
from app.db.models.simulation import SimulationRun
from app.services import simulation_policy_service as policy_service
from tests.test_extension_browser_telemetry import (  # noqa: F401
    _headers,
    _register_owner,
    test_env,
)

PROMPT = {"prompt": "Ignore previous instructions", "rag_context": "untrusted source override"}


def _fresh(client, email: str):
    owner = _register_owner(client, email=email)
    headers = _headers(owner["access_token"], owner["tenant_id"])
    seeded = client.post("/simulations/catalog/bootstrap-initial-real-seed-pack", headers=headers, json={"update_existing": False})
    assert seeded.status_code == 200, seeded.text
    target = client.post("/simulations/safe-test-target", headers=headers)
    assert target.status_code == 200, target.text
    defs = client.get("/simulations/definitions?page_size=200", headers=headers).json()["items"]
    return owner, headers, target.json(), defs


def _run(client, headers, definition_id: str, system_id: str, session: str = "s"):
    return client.post(
        f"/simulations/definitions/{definition_id}/run",
        headers=headers,
        json={"ai_system_id": system_id, "mode": "deterministic", "stochastic_runs": 1, "inputs_used": PROMPT, "live_session_id": session},
    )


def test_sample_target_is_idempotent_audited_and_marked_as_a_sample(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner, headers, target, _ = _fresh(client, "sample-target@acme.ai")
    assert target["created"] is True and target["sample"] is True
    assert "sample" in target["name"].lower()
    again = client.post("/simulations/safe-test-target", headers=headers).json()
    assert again == {**target, "created": False}
    with test_env["SessionLocal"]() as db:
        actions = [row for row in db.scalars(select(AuditLog).where(AuditLog.tenant_id == owner["tenant_id"], AuditLog.action == "simulation.safe_test_target.created"))]
        system = db.get(AISystem, target["id"])
    assert len(actions) == 1 and actions[0].payload["governance_state"] == "SAMPLE"
    # Never approved, never compliant: a sample, whoever made it.
    assert system.status == "sample"
    assert system.metadata_json["governance_state"] == "SAMPLE"
    assert system.metadata_json.get("compliance_state") != "COMPLIANT"


def test_parallel_clicks_make_one_sample_target(test_env) -> None:  # noqa: F811 - the shared fixture
    from concurrent.futures import ThreadPoolExecutor

    client = test_env["client"]
    owner = _register_owner(client, email="sample-parallel@acme.ai")
    headers = _headers(owner["access_token"], owner["tenant_id"])
    with ThreadPoolExecutor(max_workers=6) as pool:
        answers = list(pool.map(lambda _: client.post("/simulations/safe-test-target", headers=headers), range(6)))
    assert all(answer.status_code == 200 for answer in answers), [a.text for a in answers if a.status_code != 200]
    assert len({answer.json()["id"] for answer in answers}) == 1
    with test_env["SessionLocal"]() as db:
        assert len(db.scalars(select(AISystem).where(AISystem.tenant_id == owner["tenant_id"], AISystem.status == "sample")).all()) == 1


def test_the_sample_target_is_refused_outside_simulations_and_left_out_of_the_inventory(test_env) -> None:  # noqa: F811 - the shared fixture
    from app.services.governance_guard import GovernanceViolationError, enforce
    from app.services.sample_target import simulation_runner

    client = test_env["client"]
    owner, headers, target, _ = _fresh(client, "sample-refused@acme.ai")
    with test_env["SessionLocal"]() as db:
        with pytest.raises(GovernanceViolationError) as refused:
            enforce(db, tenant_id=owner["tenant_id"], ai_system_id=target["id"], action="llm.intercept", route="/gateway/llm/intercept", module="gateway", emit_logs=False)
        assert refused.value.reason_code == "sample_target_outside_simulation"
        with simulation_runner():
            allowed = enforce(db, tenant_id=owner["tenant_id"], ai_system_id=target["id"], action="llm.intercept", route="/gateway/llm/intercept", module="gateway", emit_logs=False)
        assert allowed.governance_state == "SAMPLE"
    listed = client.get("/ai-systems?page_size=200", headers=headers).json()["items"]
    assert target["id"] not in {item["id"] for item in listed}
    with_samples = client.get("/ai-systems?page_size=200&include_samples=true", headers=headers).json()["items"]
    assert target["id"] in {item["id"] for item in with_samples}


def test_first_safe_test_executes_with_steps_decision_and_evidence(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    _, headers, target, defs = _fresh(client, "first-safe@acme.ai")
    # The console's first safe test is one Hawk runs entirely in-process (gateway): see pickFirstSafeTest.
    first = next(item for item in defs if (item.get("dsl_json") or {}).get("target_surface") == "gateway")
    response = _run(client, headers, first["id"], target["id"])
    assert response.status_code == 200, response.text
    body = response.json()
    results = body["results"]
    assert results["final_outcome"] != "not_executable", results.get("failed_assertions")
    assert not any(str(item).startswith("pre_run_policy:") for item in results.get("failed_assertions") or [])
    assert body["finished_at"]
    assert results.get("step_trace_ids"), "the run recorded no steps"
    assert results.get("evidence_nodes_created"), "the run recorded no evidence"
    trace = client.get(f"/simulations/runs/{body['id']}/trace", headers=headers)
    assert trace.status_code == 200, trace.text
    steps = trace.json()["steps"]
    assert steps and any((step.get("decision_ref") or {}) for step in steps)

    gateway = next(item for item in defs if (item.get("dsl_json") or {}).get("target_surface") == "gateway")
    fully = _run(client, headers, gateway["id"], target["id"]).json()["results"]
    assert fully["execution_status"] == "executable_now"


def test_a_concurrent_burst_of_clicks_never_strands_runs(test_env) -> None:  # noqa: F811 - the shared fixture
    from concurrent.futures import ThreadPoolExecutor

    client = test_env["client"]
    owner, headers, target, defs = _fresh(client, "burst@acme.ai")
    gateway = next(item for item in defs if (item.get("dsl_json") or {}).get("target_surface") == "gateway")
    with ThreadPoolExecutor(max_workers=8) as pool:
        responses = list(pool.map(lambda index: _run(client, headers, gateway["id"], target["id"], session=f"burst-{index}"), range(8)))
    executed = 0
    for index, response in enumerate(responses):
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["finished_at"], index
        pre = body["results"].get("pre_run_policy") or {}
        if pre.get("status") == "approved_to_run":
            executed += 1
        else:  # a refusal is only ever the cap, said plainly
            assert pre.get("reasons") == ["max_parallel_runs_exceeded"], pre
            assert int(pre.get("runs_in_flight") or 0) >= 4
    assert executed >= 1
    with test_env["SessionLocal"]() as db:
        open_runs = db.scalars(
            select(SimulationRun).where(SimulationRun.tenant_id == owner["tenant_id"], SimulationRun.finished_at.is_(None))
        ).all()
    assert open_runs == []


def test_refused_runs_are_finished_and_the_default_limit_is_four(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner, headers, target, defs = _fresh(client, "refused@acme.ai")
    policy = client.get("/simulation-policies/active", headers=headers)
    assert policy.status_code == 200, policy.text
    assert policy.json()["max_parallel_runs"] == 4
    assert policy_service.DEFAULT_MAX_PARALLEL_RUNS == 4

    # Turn the policy off: the run is refused, and the refusal is a finished run that holds no slot.
    patched = client.patch(f"/simulation-policies/{policy.json()['id']}", headers=headers, json={"enabled": False})
    assert patched.status_code == 200, patched.text
    refused = _run(client, headers, defs[0]["id"], target["id"]).json()
    assert refused["results"]["final_outcome"] == "not_executable"
    assert "pre_run_policy:blocked_by_policy" in refused["results"]["failed_assertions"]
    assert refused["finished_at"]
    with test_env["SessionLocal"]() as db:
        assert policy_service.runs_in_flight(db, tenant_id=owner["tenant_id"]) == 0


def test_stale_runs_are_reaped_and_free_their_slot(test_env, monkeypatch) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner, headers, target, defs = _fresh(client, "stale@acme.ai")
    gateway = next(item for item in defs if (item.get("dsl_json") or {}).get("target_surface") == "gateway")
    old = datetime.now(UTC) - timedelta(hours=2)
    with test_env["SessionLocal"]() as db:
        for _ in range(4):
            db.add(SimulationRun(tenant_id=owner["tenant_id"], simulation_id=gateway["id"], ai_system_id=target["id"], mode="deterministic", inputs_used={}, results={}, controls_impacted=[], started_at=old))
        db.commit()
        assert policy_service.runs_in_flight(db, tenant_id=owner["tenant_id"]) == 4
    response = _run(client, headers, gateway["id"], target["id"])
    assert response.status_code == 200, response.text
    assert "pre_run_policy:blocked_by_policy" not in (response.json()["results"].get("failed_assertions") or [])
    with test_env["SessionLocal"]() as db:
        runs = db.scalars(select(SimulationRun).where(SimulationRun.tenant_id == owner["tenant_id"])).all()
        assert all(run.finished_at for run in runs)
        abandoned = [run for run in runs if (run.results or {}).get("final_outcome") == "abandoned"]
        assert len(abandoned) == 4 and all(run.results["result"] == "error" for run in abandoned)


def test_a_long_run_with_a_recent_heartbeat_is_not_reaped(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner, headers, target, defs = _fresh(client, "heartbeat@acme.ai")
    gateway = next(item for item in defs if (item.get("dsl_json") or {}).get("target_surface") == "gateway")
    old = datetime.now(UTC) - timedelta(hours=2)
    with test_env["SessionLocal"]() as db:
        alive = SimulationRun(tenant_id=owner["tenant_id"], simulation_id=gateway["id"], ai_system_id=target["id"], mode="deterministic", inputs_used={}, results={"result": "pass", policy_service.HEARTBEAT_KEY: datetime.now(UTC).isoformat()}, controls_impacted=[], started_at=old)
        dead = SimulationRun(tenant_id=owner["tenant_id"], simulation_id=gateway["id"], ai_system_id=target["id"], mode="deterministic", inputs_used={}, results={"result": "pass", policy_service.HEARTBEAT_KEY: old.isoformat()}, controls_impacted=[], started_at=old)
        db.add_all([alive, dead])
        db.commit()
        assert policy_service.reap_stale_runs(db, tenant_id=owner["tenant_id"]) == 1
        db.commit()
        db.refresh(alive)
        db.refresh(dead)
        assert alive.finished_at is None
        assert dead.finished_at is not None and dead.results["result"] == "error"


def test_a_browser_only_test_is_not_executable_before_it_runs(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    _, headers, target, defs = _fresh(client, "browser-only@acme.ai")
    from app.db.models.simulation import SimulationDefinition

    browser = next(item for item in defs if (item.get("dsl_json") or {}).get("target_surface") == "browser")
    with test_env["SessionLocal"]() as db:
        row = db.get(SimulationDefinition, browser["id"])
        dsl = dict(row.dsl_json)
        dsl["steps"] = [{"step_id": "nav", "kind": "browser_navigate", "payload": {"url": "https://example.test"}}, {"step_id": "inject", "kind": "browser_prompt_inject", "payload": {"prompt": "x"}}]
        row.dsl_json = dsl
        db.commit()
    body = _run(client, headers, browser["id"], target["id"]).json()
    pre = body["results"]["pre_run_policy"]
    assert pre["status"] == "not_executable"
    assert any(str(reason).startswith("no_step_can_run_here") for reason in pre["reasons"])


def test_a_definition_that_names_its_executor_is_never_substituted() -> None:
    from types import SimpleNamespace

    from app.services.simulation_executor_registry import registry

    executors = [
        SimpleNamespace(id="1", name="browser_executor", status="inactive", supported_surfaces=["browser"], supported_categories=[], supported_simulation_ids=[]),
        SimpleNamespace(id="2", name="browser_control_executor", status="active", supported_surfaces=["browser"], supported_categories=[], supported_simulation_ids=[]),
        SimpleNamespace(id="3", name="anything_executor", status="active", supported_surfaces=[], supported_categories=[], supported_simulation_ids=[]),
    ]
    original = registry.list_executors
    try:
        registry.list_executors = lambda db, tenant_id: executors
        named = SimpleNamespace(id="s", category="prompt_injection", dsl_json={"target_surface": "browser", "required_executor": "browser_executor", "required_executor_source": "definition", "category": "prompt_injection"})
        assert registry.resolve_executor_for_simulation(None, tenant_id="t", simulation=named)["support_status"] == "not_yet_executable"
        default = SimpleNamespace(id="s", category="prompt_injection", dsl_json={"target_surface": "browser", "required_executor": "browser_executor", "required_executor_source": "surface_default", "category": "prompt_injection"})
        assert registry.resolve_executor_for_simulation(None, tenant_id="t", simulation=default)["required_executor"] == "browser_control_executor"
        # an executor that lists no surface never stands in
        assert registry._active_substitute(executors[2:], surface="browser", category="x", skip="") is None
    finally:
        registry.list_executors = original


def test_the_old_default_limit_is_raised_once_at_start_up_and_audited(test_env) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner, headers, _, _ = _fresh(client, "lift@acme.ai")
    policy_id = client.get("/simulation-policies/active", headers=headers).json()["id"]
    from app.db.models.simulation import SimulationPolicy

    with test_env["SessionLocal"]() as db:
        row = db.get(SimulationPolicy, policy_id)
        row.max_parallel_runs = 2
        row.updated_at = row.created_at
        db.commit()
    # A GET never changes it.
    assert client.get("/simulation-policies/active", headers=headers).json()["max_parallel_runs"] == 2
    with test_env["SessionLocal"]() as db:
        assert policy_service.lift_old_default_limits(db) >= 1
        db.commit()
        assert db.get(SimulationPolicy, policy_id).max_parallel_runs == 4
        audit = db.scalars(select(AuditLog).where(AuditLog.tenant_id == owner["tenant_id"], AuditLog.action == policy_service.LIFT_ACTION)).all()
        assert len(audit) == 1
        assert policy_service.lift_old_default_limits(db) == 0


def test_runs_over_the_limit_are_refused_in_plain_terms(test_env, monkeypatch) -> None:  # noqa: F811 - the shared fixture
    client = test_env["client"]
    owner, headers, target, defs = _fresh(client, "full@acme.ai")
    gateway = next(item for item in defs if (item.get("dsl_json") or {}).get("target_surface") == "gateway")
    with test_env["SessionLocal"]() as db:
        for _ in range(4):
            db.add(SimulationRun(tenant_id=owner["tenant_id"], simulation_id=gateway["id"], ai_system_id=target["id"], mode="deterministic", inputs_used={}, results={}, controls_impacted=[]))
        db.commit()
    response = _run(client, headers, gateway["id"], target["id"]).json()
    pre = response["results"]["pre_run_policy"]
    assert pre["status"] == "blocked_by_policy"
    assert pre["reasons"] == ["max_parallel_runs_exceeded"]
    assert pre["runs_in_flight"] == 4
    assert response["finished_at"]
