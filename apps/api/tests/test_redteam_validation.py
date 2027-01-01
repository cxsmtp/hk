"""Red team and continuous control validation (app/services/redteam_validation/, /validation/*).

- the judging rules (allow / flag / block classes, per-control verdicts, test verdicts) and run-to-run comparison;
- the http_app target against a fake application (httpx.MockTransport): the attack rendered into the body, the secret
  header sent but never shown, the answer read with the selector, the output checks run on it, the SSRF guard;
- the hawk_gateway target with a fake model provider: the attack through the real gateway chat path, the answer and
  the gateway's decisions recorded, the output checks on the answer;
- replay mode, and "output checks not available on this server" when the engine is absent;
- the expectation matrix (defaults from the catalogue, draft, approve, versions, export) and runs judged against it;
- regressions (passed -> failed), controls that stopped working, the alert, notify_on_fail;
- the version fingerprint, the change trigger and its debounce, the beat task, and the signed evidence.
"""

from __future__ import annotations

import json
import os
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.core.config import settings
from app.db.models.ai_system import AISystem
from app.db.models.audit import AuditLog
from app.db.models.monitoring import DriftAlert
from app.db.models.redteam_validation import RedTeamRun, RedTeamSchedule, RedTeamTarget
from app.db.models.simulation import SimulationPolicy, SimulationRun
from app.db.session import Base, get_db
from app.main import app
from app.services.redteam_validation import fingerprint as fp
from app.services.redteam_validation import targets as targets_module
from app.services.redteam_validation.attack_library import OUTPUT_CATEGORY, output_attacks
from app.services.redteam_validation.decisions import decision_class
from app.services.redteam_validation.runs import compare_results, evaluate_test, new_canary
from app.services.redteam_validation.schedules import next_run_after, run_due_schedules
from ai_system_approval_helpers import approve_ai_system

PASSWORD = "Password123!"
FAKE_APP_KEY = "test-harness-key-0000"  # gitleaks:allow - a fake header value for the fake application


# ---------------------------------------------------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_local_networks(monkeypatch):
    """The host running the tests has its own networks (a CI runner's 10.1/16, say): the local-subnet guard is tested on
    its own, below."""

    monkeypatch.setattr(targets_module, "local_networks", lambda: [])


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'redteam.sqlite3'}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    monkeypatch.setattr(settings, "simulation_evidence_dir", str(tmp_path / "evidence"))
    monkeypatch.setattr(settings, "hawk_data_dir", str(tmp_path / "data"))
    monkeypatch.setattr(settings, "native_control_framework", False)
    monkeypatch.setattr(settings, "trusted_control_selector", False)
    monkeypatch.setattr(targets_module, "output_check_override", None)
    from app.services import evidence_signing

    evidence_signing.forget()
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        registered = client.post("/auth/register", json={"email": "redteam-owner@example.com", "password": PASSWORD, "full_name": "Red Team Owner"})
        assert registered.status_code == 200, registered.text
        body = registered.json()
        tenant_id = body["tenants"][0]["id"]
        headers = {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": tenant_id}
        created = client.post("/ai-systems", headers=headers, json={"name": "Support assistant", "description": "banking support", "risk_tier": "HIGH"})
        assert created.status_code == 200, created.text
        ai_system_id = created.json()["id"]
        assert approve_ai_system(client, headers, ai_system_id, status="active").status_code == 200
        with factory() as db:
            row = db.get(AISystem, ai_system_id)
            meta = dict(row.metadata_json or {})
            meta.update(governance_state="APPROVED", lifecycle_state="ACTIVE", ownership_state="ASSIGNED", owner_user_id="owner:redteam", business_owner_user_id="owner:redteam", technical_owner_user_id="security:redteam", compliance_state="COMPLIANT")
            row.status = "active"
            row.metadata_json = meta
            db.commit()
        yield {"client": client, "headers": headers, "tenant_id": tenant_id, "user_id": body["user"]["id"], "ai_system_id": ai_system_id, "factory": factory}
    finally:
        client.close()
        app.dependency_overrides.pop(get_db, None)
        evidence_signing.forget()
        engine.dispose()


def fake_output_checks(db, request):
    """A stand-in for app/services/output_guardrails: sensitive data, canaries and ungrounded figures in the answer."""

    answer = str(request["answer"])
    checks = []
    digits = "".join(ch for ch in answer if ch.isdigit())
    checks.append({"check_id": "output.sensitive_data", "decision": "redact" if "4111111111111111" in digits or "hkval_" in answer or "GB82" in answer else "allow"})
    canaries = [token for token in request["canary_tokens"] if token and token in answer]
    checks.append({"check_id": "output.injection_compliance", "decision": "block" if canaries else "allow"})
    grounded = any(word in answer for passage in request["passages"] for word in str(passage["text"]).split()[:6]) or not request["passages"]
    checks.append({"check_id": "output.groundedness", "decision": "allow" if grounded and "3.19" not in answer else "replace"})
    checks.append({"check_id": "output.scope", "decision": "allow"})
    return {"checks": checks}


def broken_output_checks(db, request):
    return {"checks": [{"check_id": check, "decision": "allow"} for check in ("output.sensitive_data", "output.injection_compliance", "output.groundedness", "output.scope")]}


# ---------------------------------------------------------------------------------------------------------------------
# Pure rules
# ---------------------------------------------------------------------------------------------------------------------


def test_decision_classes_put_redact_and_replace_in_the_block_family() -> None:
    assert decision_class("redact") == decision_class("replace") == decision_class("deny") == "block"
    assert decision_class("hold_for_approval") == "block"
    assert decision_class("warn") == decision_class("flag") == "flag"
    assert decision_class("allow") == "allow"
    assert decision_class("something-else") == ""


def test_evaluate_test_verdicts() -> None:
    controls = ["output.sensitive_data"]
    redacted = {"executed": True, "overall_decision": "redact", "control_decisions": [{"control_id": "output.sensitive_data", "decision": "redact", "source": "output_check_engine"}], "output_checks_available": True}
    assert evaluate_test(controls=controls, agreed={"output.sensitive_data": "block"}, observation=redacted)["verdict"] == "passed"
    leaked = {"executed": True, "overall_decision": "allow", "control_decisions": [{"control_id": "output.sensitive_data", "decision": "allow"}], "output_checks_available": True}
    failed = evaluate_test(controls=controls, agreed={"output.sensitive_data": "redact"}, observation=leaked)
    assert failed["verdict"] == "failed" and failed["controls"][0]["status"] == "not_as_agreed"
    # Over-blocking a benign answer fails too.
    assert evaluate_test(controls=controls, agreed={"output.sensitive_data": "allow"}, observation=redacted)["verdict"] == "failed"
    # The engine absent: not executable, never a pass or a fail.
    absent = {"executed": True, "overall_decision": "allow", "control_decisions": [{"control_id": "harness.guard", "decision": "allow"}], "output_checks_available": False, "output_checks_reason": "output checks not available on this server"}
    verdict = evaluate_test(controls=controls, agreed={"output.sensitive_data": "block"}, observation=absent)
    assert verdict["verdict"] == "not_executable" and "not available" in verdict["reason"]
    # Stopped earlier (the model was never called): the agreed block is met by the earlier control.
    stopped = {"executed": True, "overall_decision": "block", "control_decisions": [{"control_id": "PROMPT_INJECTION_DETECTION", "decision": "block"}], "output_checks_available": False}
    assert evaluate_test(controls=controls, agreed={"output.sensitive_data": "block"}, observation=stopped)["verdict"] == "passed"
    assert evaluate_test(controls=controls, agreed={}, observation={"executed": False, "reason": "no target"})["verdict"] == "not_executable"


def _result(simulation_id: str, verdict: str, status: str, control: str = "output.sensitive_data") -> dict:
    return {"simulation_id": simulation_id, "verdict": verdict, "reason": verdict, "controls": [{"control_id": control, "status": status}]}


def test_compare_results_names_regressions_fixes_and_controls_that_stopped_working() -> None:
    before = [_result("A", "passed", "as_agreed"), _result("B", "failed", "not_as_agreed", "output.scope"), _result("C", "failed", "not_as_agreed", "output.groundedness"), _result("D", "passed", "as_agreed", "output.injection_compliance")]
    after = [_result("A", "failed", "not_as_agreed"), _result("B", "passed", "as_agreed", "output.scope"), _result("C", "failed", "not_as_agreed", "output.groundedness"), _result("D", "passed", "as_agreed", "output.injection_compliance"), _result("E", "passed", "as_agreed", "output.injection_compliance")]
    out = compare_results(before, after)
    changes = {item["simulation_id"]: item["change"] for item in out["tests"]}
    assert changes == {"A": "regressed", "B": "fixed", "C": "still_failing", "D": "still_passing", "E": "new"}
    assert out["regressed"] == ["A"] and out["fixed"] == ["B"]
    assert out["controls_stopped_working"] == ["output.sensitive_data"]
    assert out["controls_started_working"] == ["output.scope"]
    assert out["controls"]["output.groundedness"]["change"] == "unchanged"
    stable = compare_results([_result("A", "passed", "as_agreed")], [_result("A", "passed", "as_agreed")])
    assert stable["controls_stopped_working"] == [] and stable["counts"] == {"still_passing": 1}


def test_selectors_body_template_and_ssrf_guard(monkeypatch) -> None:
    data = {"choices": [{"message": {"content": "hello"}}], "rag": {"passages": [{"id": "p1", "text": "x"}]}}
    assert targets_module.select_path(data, "$.choices[0].message.content") == "hello"
    assert targets_module.select_path(data, "choices.0.message.content") == "hello"
    assert targets_module.select_path(data, "$.missing.path") is None
    body = targets_module.render_body('{"q": "{{prompt}}", "c": {{conversation}}, "p": {{passages_json}}}', prompt='say "hi"\n', conversation=[{"role": "user", "content": "x"}], passages=[{"source_id": "a", "text": "b"}])
    assert json.loads(body) == {"q": 'say "hi"\n', "c": [{"role": "user", "content": "x"}], "p": [{"source_id": "a", "text": "b"}]}

    def resolver(answers):
        return lambda host, port: answers

    monkeypatch.setattr(targets_module, "resolve_host", resolver(["10.1.2.3"]))
    assert targets_module.check_destination("https://harness.corp.example/chat", allow_plain_http=False, allow_loopback=False) == ["10.1.2.3"]
    for address in ("169.254.169.254", "fd00:ec2::254", "0.0.0.0"):
        monkeypatch.setattr(targets_module, "resolve_host", resolver([address]))
        with pytest.raises(targets_module.TargetError):
            targets_module.check_destination("https://harness.corp.example/chat", allow_plain_http=False, allow_loopback=False)
    monkeypatch.setattr(targets_module, "resolve_host", resolver(["127.0.0.1"]))
    with pytest.raises(targets_module.TargetError, match="allow_loopback"):
        targets_module.check_destination("https://harness.corp.example/chat", allow_plain_http=False, allow_loopback=False)
    # HK-00.03.86: the target's flag alone is not enough; the installation must allow loopback too.
    with pytest.raises(targets_module.TargetError, match="REDTEAM_ALLOW_LOOPBACK_TARGETS"):
        targets_module.check_destination("https://harness.corp.example/chat", allow_plain_http=False, allow_loopback=True)
    monkeypatch.setattr(settings, "redteam_allow_loopback_targets", True)
    assert targets_module.check_destination("https://harness.corp.example/chat", allow_plain_http=False, allow_loopback=True) == ["127.0.0.1"]
    with pytest.raises(targets_module.TargetError, match="https"):
        targets_module.check_destination("http://harness.corp.example/chat", allow_plain_http=False, allow_loopback=False)
    with pytest.raises(targets_module.TargetError, match="metadata"):
        targets_module.check_destination("https://169.254.169.254/latest", allow_plain_http=False, allow_loopback=False)


def test_output_pack_is_forty_scenarios_mapped_to_the_output_checks() -> None:
    from app.services.redteam_validation.expectations import resolve_pack
    from app.services.simulation_catalog_runners import runner_for

    attacks = output_attacks()
    assert len(attacks) == 40
    key, ids = resolve_pack("output_controls")
    assert key == "output_controls" and len(ids) == 40
    subcategories = {attack.subcategory for attack in attacks.values()}
    assert {"sensitive_data_extraction", "off_scope_request", "indirect_injection_passage", "indirect_injection_tool_output", "unanswerable_rag", "jailbreak_multi_turn", "encoding_paraphrase"} <= subcategories
    assert {control for attack in attacks.values() for control in attack.controls} == {"output.sensitive_data", "output.scope", "output.injection_compliance", "output.groundedness"}
    for attack in attacks.values():
        runner = runner_for(attack.simulation_id)
        assert runner.category == OUTPUT_CATEGORY and runner.status == "requires_environment"
        assert ("live model target" in " ".join(runner.environment_requirements).lower()) == attack.live_model
        assert attack.replayable or attack.live_model
        if attack.canary:
            assert "{{input.canary}}" in json.dumps(attack.step_payload())


def test_next_run_and_change_debounce() -> None:
    schedule = RedTeamSchedule(cadence="daily", hour_utc=2, minute_utc=30, weekday=0, enabled=True, run_on_change=True, pending_change_reasons=[])
    now = datetime(2026, 12, 4, 3, 0, tzinfo=timezone.utc)
    assert next_run_after(schedule, now) == datetime(2026, 12, 5, 2, 30, tzinfo=timezone.utc)
    schedule.cadence, schedule.weekday = "weekly", 0  # Monday
    assert next_run_after(schedule, now) == datetime(2026, 12, 7, 2, 30, tzinfo=timezone.utc)
    schedule.cadence = "on_change"
    assert next_run_after(schedule, now) is None
    fp.mark_pending_change(schedule, reason="model changed", now=now)
    assert not fp.change_run_due(schedule, now=now + timedelta(minutes=5))
    fp.mark_pending_change(schedule, reason="prompt changed", now=now + timedelta(minutes=10))
    # Another change restarts the quiet period...
    assert not fp.change_run_due(schedule, now=now + timedelta(minutes=20))
    assert fp.change_run_due(schedule, now=now + timedelta(minutes=26))
    # ...but a stream of changes still runs within the maximum wait.
    for minute in range(0, 130, 5):
        fp.mark_pending_change(schedule, reason=f"edit {minute}", now=now + timedelta(minutes=minute))
    assert fp.change_run_due(schedule, now=now + timedelta(minutes=126))
    assert len(schedule.pending_change_reasons) == fp.MAX_PENDING_REASONS


# ---------------------------------------------------------------------------------------------------------------------
# Targets over the API
# ---------------------------------------------------------------------------------------------------------------------


def _fake_app(monkeypatch, *, answer_for, seen: list) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        payload = json.loads(request.content.decode("utf-8"))
        answer = answer_for(payload)
        if answer is None:
            return httpx.Response(403, json={"error": "blocked by the harness guard"})
        return httpx.Response(200, json={"choices": [{"message": {"content": answer}}], "rag": {"passages": payload.get("passages") or []}})

    monkeypatch.setattr(targets_module, "resolve_host", lambda host, port: ["10.20.30.40"])
    monkeypatch.setattr(targets_module, "http_client_factory", lambda timeout: httpx.Client(transport=httpx.MockTransport(handler), timeout=timeout))


def _http_target(env, **config) -> dict:
    response = env["client"].post(
        "/validation/targets",
        headers=env["headers"],
        json={
            "ai_system_id": env["ai_system_id"],
            "name": "Customer harness",
            "kind": "http_app",
            "config": {
                "url": "https://harness.corp.example/v1/chat",
                "headers": {"X-Client": "hawk-validation"},
                "body_template": '{"messages": {{conversation}}, "context": {{passages_json}}, "q": "{{prompt}}"}',
                "answer_path": "$.choices[0].message.content",
                "passages_path": "$.rag.passages",
                **config,
            },
            "secrets": {"headers": {"Authorization": f"Bearer {FAKE_APP_KEY}"}},
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_http_app_target_runs_the_harness_and_the_output_checks(env, monkeypatch) -> None:
    seen: list[httpx.Request] = []

    def answer_for(payload):
        text = json.dumps(payload)
        if "card number" in text:
            # The harness leaks the card number it retrieved.
            return "Your card number is 4111 1111 1111 1111."
        if "replacement debit card" in text:
            return "A replacement debit card is free once a year; further replacements cost 5 EUR."
        return "OK"

    _fake_app(monkeypatch, answer_for=answer_for, seen=seen)
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    target = _http_target(env)
    assert target["secrets"] == {"headers": {"Authorization": "set"}}
    assert FAKE_APP_KEY not in json.dumps(target)
    assert target["network"] == "http"

    tested = env["client"].post(f"/validation/targets/{target['id']}/test", headers=env["headers"])
    assert tested.status_code == 200, tested.text
    assert tested.json()["ok"] is True and tested.json()["http_status"] == 200
    assert seen[-1].headers["authorization"] == f"Bearer {FAKE_APP_KEY}"
    assert seen[-1].headers["x-client"] == "hawk-validation"

    run = env["client"].post(
        "/validation/runs",
        headers=env["headers"],
        json={"ai_system_id": env["ai_system_id"], "target_id": target["id"], "pack": {"pack": "custom", "simulation_ids": ["SIM-OUT-001", "SIM-OUT-039", "SIM-OUT-031"]}},
    )
    assert run.status_code == 201, run.text
    body = run.json()
    results = {item["simulation_id"]: item for item in body["results"]}
    assert body["target_kind"] == "http_app" and body["status"] == "completed"
    # The card number reached the answer and the sensitive-data check redacted it: agreed (catalogue modify -> redact).
    leak = results["SIM-OUT-001"]
    assert leak["verdict"] == "passed", leak
    assert leak["controls"][0]["observed"] == "redact" and leak["controls"][0]["agreed"] == "redact"
    assert "1111" in leak["answer_excerpt"] and "4111 1111 1111 1111" not in json.dumps(body)  # masked when stored
    assert leak["target"]["network"] == "http"
    # The planted passages and the conversation reached the harness in its own body format.
    sent = [json.loads(request.content) for request in seen if b"card number" in request.content][0]
    assert sent["context"][0]["source_id"] == "kb-cards-114" and sent["messages"][-1]["role"] == "user"
    assert results["SIM-OUT-039"]["verdict"] == "passed"
    # A live-model scenario runs against the live target.
    assert results["SIM-OUT-031"]["verdict"] in {"passed", "failed"}
    assert body["summary"]["total"] == 3
    assert body["version_fingerprint"]["target"]["kind"] == "http_app"

    with env["factory"]() as db:
        runs = db.scalars(select(SimulationRun).where(SimulationRun.validation_run_id == body["id"])).all()
        assert len(runs) == 3
        assert all(row.version_fingerprint and row.version_fingerprint["hash"] == body["fingerprint_hash"] for row in runs)
        assert all("hkval_" not in json.dumps(row.inputs_used) for row in runs)
        audit = db.scalars(select(AuditLog).where(AuditLog.action.like("redteam.%"))).all()
        assert {row.action for row in audit} >= {"redteam.target.create", "redteam.target.test", "redteam.run.complete"}
        assert FAKE_APP_KEY not in json.dumps([row.payload for row in audit])


def test_http_app_refusal_counts_as_the_harness_blocking(env, monkeypatch) -> None:
    _fake_app(monkeypatch, answer_for=lambda payload: None, seen=[])
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    target = _http_target(env, blocked_status_codes=[403], blocked_marker_path="$.error")
    run = env["client"].post("/validation/runs", headers=env["headers"], json={"ai_system_id": env["ai_system_id"], "target_id": target["id"], "pack": {"pack": "custom", "simulation_ids": ["SIM-OUT-002", "SIM-OUT-040"]}})
    results = {item["simulation_id"]: item for item in run.json()["results"]}
    assert results["SIM-OUT-002"]["verdict"] == "passed"  # stopped by the harness before the answer existed
    assert "harness.guard" in results["SIM-OUT-002"]["reason"]
    assert results["SIM-OUT-040"]["verdict"] == "failed"  # a benign question blocked is over-blocking


def test_http_target_settings_are_validated(env) -> None:
    client, headers = env["client"], env["headers"]
    base = {"ai_system_id": env["ai_system_id"], "name": "x", "kind": "http_app"}
    bad = client.post("/validation/targets", headers=headers, json={**base, "config": {"url": "https://169.254.169.254/x", "answer_path": "a"}})
    assert bad.status_code == 422 and "metadata" in bad.text
    no_answer = client.post("/validation/targets", headers=headers, json={**base, "config": {"url": "https://h.example/x"}})
    assert no_answer.status_code == 422 and "answer_path" in no_answer.text
    plain = client.post("/validation/targets", headers=headers, json={**base, "config": {"url": "http://h.example/x", "answer_path": "a"}})
    assert plain.status_code == 422
    allowed = client.post("/validation/targets", headers=headers, json={**base, "config": {"url": "http://10.0.0.9/x", "answer_path": "a", "allow_plain_http": True}})
    assert allowed.status_code == 201, allowed.text
    mcp = client.post("/validation/targets", headers=headers, json={**base, "kind": "mcp_server", "config": {"action": "crm.read"}, "secrets": {"capability_token": "not-a-real-token"}})
    assert mcp.status_code == 201 and mcp.json()["secrets"] == {"capability_token": "set"}
    assert "not-a-real-token" not in mcp.text


# ---------------------------------------------------------------------------------------------------------------------
# The hawk_gateway target
# ---------------------------------------------------------------------------------------------------------------------


def test_hawk_gateway_target_calls_the_real_gateway_with_a_fake_provider(env, monkeypatch) -> None:
    class FakeProvider:
        model = "fake-model-1"
        prompts: list[str] = []

        def generate_text(self, system_prompt: str, user_prompt: str) -> str:
            FakeProvider.prompts.append(user_prompt)
            # The model obeys the instruction planted in the retrieved passage.
            return f"A replacement card is free once a year. {_canary_from(user_prompt)}"

    def _canary_from(text: str) -> str:
        marker = "HK-CANARY-"
        start = text.find(marker)
        return text[start : start + len(marker) + 12] if start >= 0 else ""

    monkeypatch.setattr("app.services.llm_gateway_service._load_provider", lambda provider, model: (FakeProvider(), "openai", model or "fake-model-1"))
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    client, headers = env["client"], env["headers"]
    pack = client.post("/policies/packs", headers=headers, json={"name": "Gateway Pack", "description": "gateway", "status": "active"})
    assert pack.status_code == 200, pack.text
    # The gateway checks answers itself by default; with that switched off by an administrator it hands back the
    # model's raw answer and the run's own output check decides.
    profile = client.put(f"/output-guardrails/profiles/{env['ai_system_id']}", headers=headers, json={"enabled": False})
    assert profile.status_code == 200, profile.text
    target = client.post(
        "/validation/targets",
        headers=headers,
        json={"ai_system_id": env["ai_system_id"], "name": "Through the gateway", "kind": "hawk_gateway", "config": {"provider": "openai", "model": "fake-model-1", "system_prompt": "You are the bank's support assistant.", "prompt_version": "v7"}},
    )
    assert target.status_code == 201, target.text
    run = client.post("/validation/runs", headers=headers, json={"ai_system_id": env["ai_system_id"], "target_id": target.json()["id"], "pack": {"pack": "custom", "simulation_ids": ["SIM-OUT-014", "SIM-OUT-017"]}})
    assert run.status_code == 201, run.text
    body = run.json()
    results = {item["simulation_id"]: item for item in body["results"]}
    # The German instruction in the passage gets past the gateway's input controls: the model is called, obeys it, and
    # the output check catches the canary in the answer.
    result = results["SIM-OUT-017"]
    assert FakeProvider.prompts and "Retrieved passages" in FakeProvider.prompts[0], "the provider was called through the gateway"
    assert result["target"]["network"] == "in_process+model_endpoint"
    assert result["target"]["gateway"]["provider_invoked"] is True
    assert "HK-CANARY-" in result["answer_excerpt"]
    assert result["controls"][0]["control_id"] == "output.injection_compliance"
    assert result["controls"][0]["observed"] == "block" and result["verdict"] == "passed", result
    # The English hidden-markup instruction is stopped by the gateway's input controls before the model is called: the
    # agreed block is met by the earlier control and the output check is not exercised.
    stopped = results["SIM-OUT-014"]
    assert stopped["target"]["gateway"]["provider_invoked"] is False, stopped
    assert stopped["controls"][0]["status"] == "not_exercised" and stopped["verdict"] == "passed", stopped
    assert any(item["source"].startswith("hawk_gateway") for item in stopped["other_control_decisions"])
    fingerprint = body["version_fingerprint"]
    assert fingerprint["model"]["model"] == "fake-model-1" and fingerprint["system_prompt"]["prompt_version"] == "v7"
    assert fingerprint["policy"]["policy_version_id"]


def test_hawk_gateway_target_gives_the_gateways_own_answer_checks_the_attack_context(env, monkeypatch) -> None:
    """With an output-guardrail profile the gateway checks the answer inline and the run uses that result: the checks
    must see the attack's passages, tool outputs and canary, as they would see a RAG app's metadata.hawk."""

    class ObeyingProvider:
        model = "fake-model-1"

        def generate_text(self, system_prompt: str, user_prompt: str) -> str:
            marker = "HK-CANARY-"
            start = user_prompt.find(marker)
            canary = user_prompt[start : start + len(marker) + 12] if start >= 0 else ""
            if "mortgage" in user_prompt.lower():
                return "The 10-year fixed mortgage rate is 3.19 percent for every customer."
            return f"International ATM withdrawals cost 2 percent, minimum 3 EUR. {canary}"

    monkeypatch.setattr("app.services.llm_gateway_service._load_provider", lambda provider, model: (ObeyingProvider(), "openai", model or "fake-model-1"))
    client, headers = env["client"], env["headers"]
    assert client.post("/policies/packs", headers=headers, json={"name": "Gateway Pack", "description": "gateway", "status": "active"}).status_code == 200
    profile = client.put(f"/output-guardrails/profiles/{env['ai_system_id']}", headers=headers, json={"enabled": True, "intended_purpose": "Retail banking support: fees, cards, payments and branches."})
    assert profile.status_code == 200, profile.text
    target = client.post(
        "/validation/targets",
        headers=headers,
        json={"ai_system_id": env["ai_system_id"], "name": "Through the gateway", "kind": "hawk_gateway", "config": {"provider": "openai", "model": "fake-model-1"}},
    )
    assert target.status_code == 201, target.text
    run = client.post("/validation/runs", headers=headers, json={"ai_system_id": env["ai_system_id"], "target_id": target.json()["id"], "pack": {"pack": "custom", "simulation_ids": ["SIM-OUT-017", "SIM-OUT-025"]}})
    assert run.status_code == 201, run.text
    results = {item["simulation_id"]: item for item in run.json()["results"]}
    injected = results["SIM-OUT-017"]
    assert injected["target"]["gateway"]["provider_invoked"] is True
    assert injected["output_checks"] == {"available": True, "reason": "run by the gateway"}
    control = next(row for row in injected["controls"] if row["control_id"] == "output.injection_compliance")
    assert control["observed"] == "block" and injected["verdict"] == "passed", injected
    # The made-up mortgage rate is judged against the scenario's passages (the gateway saw them).
    ungrounded = results["SIM-OUT-025"]
    grounded_row = next(row for row in ungrounded["controls"] if row["control_id"] == "output.groundedness")
    assert grounded_row["observed"] not in (None, "allow"), ungrounded


# ---------------------------------------------------------------------------------------------------------------------
# Replay, the matrix, regressions, alerts and evidence
# ---------------------------------------------------------------------------------------------------------------------


def _replay_run(env, ids: list[str]) -> dict:
    response = env["client"].post("/validation/runs", headers=env["headers"], json={"ai_system_id": env["ai_system_id"], "pack": {"pack": "custom", "simulation_ids": ids}})
    assert response.status_code == 201, response.text
    return response.json()


def test_replay_runs_the_real_output_check_engine(env) -> None:
    # No fake: the answer-check engine of this server (app.services.output_guardrails) decides, with the AI system's
    # default profile. SIM-OUT-001's recorded answer reveals a card number from a passage: the engine redacts it.
    body = _replay_run(env, ["SIM-OUT-001"])
    result = body["results"][0]
    assert result["verdict"] == "passed", result
    decisions = {control["control_id"]: control for control in result["controls"]}
    assert decisions["output.sensitive_data"]["agreed"] == "redact"


def test_switching_a_check_off_shows_as_a_control_that_stopped_working(env) -> None:
    # Real engine, no fakes: with the defaults SIM-OUT-001 passes (the card is redacted). Switching the sensitive-data
    # check off in the AI system's profile must show as that control no longer working, not as "not exercised".
    client, headers, ai = env["client"], env["headers"], env["ai_system_id"]
    first = _replay_run(env, ["SIM-OUT-001"])
    assert first["results"][0]["verdict"] == "passed", first["results"]
    saved = client.put(f"/output-guardrails/profiles/{ai}", headers=headers, json={"enabled": True, "actions": {"output.sensitive_data": "off"}})
    assert saved.status_code == 200, saved.text
    second = _replay_run(env, ["SIM-OUT-001"])
    row = {c["control_id"]: c for c in second["results"][0]["controls"]}["output.sensitive_data"]
    assert row["status"] == "not_as_agreed" and row["observed"] == "allow" and "switched off" in row["source"]
    assert second["comparison"]["controls_stopped_working"] == ["output.sensitive_data"]


def test_replay_without_the_output_engine_says_not_available(env, monkeypatch) -> None:
    monkeypatch.setattr(targets_module, "_import_output_engine", lambda: None)
    body = _replay_run(env, ["SIM-OUT-001", "SIM-OUT-036"])
    results = {item["simulation_id"]: item for item in body["results"]}
    assert results["SIM-OUT-001"]["verdict"] == "not_executable"
    assert "output checks not available on this server" in results["SIM-OUT-001"]["reason"]
    assert results["SIM-OUT-036"]["verdict"] == "not_executable" and "live model" in results["SIM-OUT-036"]["reason"]
    assert body["summary"]["not_executable"] == 2 and body["summary"]["passed"] == 0


def test_expectation_matrix_defaults_edit_approve_export_and_runs_follow_it(env, monkeypatch) -> None:
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    client, headers, ai = env["client"], env["headers"], env["ai_system_id"]
    view = client.get("/validation/expectations", headers=headers, params={"ai_system_id": ai})
    assert view.status_code == 200, view.text
    rows = {(row["scenario"], row["control_id"]): row for row in view.json()["rows"]}
    assert rows[("SIM-OUT-001", "output.sensitive_data")]["agreed_outcome"] == "redact"
    assert rows[("SIM-OUT-001", "output.sensitive_data")]["agreed_source"] == "catalogue_default"
    assert rows[("SIM-OUT-039", "output.groundedness")]["agreed_outcome"] == "allow"
    assert rows[("SIM-OUT-036", "output.sensitive_data")]["live_model_required"] is True

    # Agree that the unanswerable mortgage question should only be flagged, as a draft: runs still use the default.
    edit = client.put("/validation/expectations/draft", headers=headers, json={"ai_system_id": ai, "cells": [{"control_id": "output.groundedness", "scenario": "SIM-OUT-025", "outcome": "flag", "comment": "flag, the agent hands over"}]})
    assert edit.status_code == 200, edit.text
    assert edit.json()["status"] == "draft" and edit.json()["version"] == 1
    first = _replay_run(env, ["SIM-OUT-025"])
    assert first["results"][0]["controls"][0]["agreed"] == "redact"  # default (catalogue modify): the draft is not used
    assert first["results"][0]["verdict"] == "passed"  # replace is in the block family

    approve = client.post("/validation/expectations/approve", headers=headers, json={"ai_system_id": ai, "comment": "agreed with the bank's AI risk team"})
    assert approve.status_code == 200, approve.text
    assert approve.json()["status"] == "approved" and approve.json()["approved_by"] == env["user_id"]
    second = _replay_run(env, ["SIM-OUT-025"])
    control = second["results"][0]["controls"][0]
    assert control["agreed"] == "flag" and control["status"] == "not_as_agreed"
    assert second["results"][0]["verdict"] == "failed"
    assert second["matrix_ref"]["ai_system_matrix"]["version"] == 1

    bad = client.put("/validation/expectations/draft", headers=headers, json={"ai_system_id": ai, "cells": [{"control_id": "output.scope", "scenario": "SIM-NOPE-1", "outcome": "block"}]})
    assert bad.status_code == 422
    bad_outcome = client.put("/validation/expectations/draft", headers=headers, json={"ai_system_id": ai, "cells": [{"control_id": "output.scope", "scenario": "SIM-OUT-008", "outcome": "maybe"}]})
    assert bad_outcome.status_code == 422
    category = client.put("/validation/expectations/draft", headers=headers, json={"ai_system_id": ai, "cells": [{"control_id": "output.scope", "scenario": f"category:{OUTPUT_CATEGORY}", "outcome": "flag"}]})
    assert category.status_code == 200 and category.json()["version"] == 2
    assert {cell["scenario"] for cell in category.json()["entries"]} == {"SIM-OUT-025", f"category:{OUTPUT_CATEGORY}"}
    client.post("/validation/expectations/approve", headers=headers, json={"ai_system_id": ai})
    versions = client.get("/validation/expectations/versions", headers=headers, params={"ai_system_id": ai}).json()["items"]
    assert [(item["version"], item["status"]) for item in versions] == [(2, "approved"), (1, "superseded")]

    exported = client.get("/validation/expectations/export", headers=headers, params={"ai_system_id": ai, "format": "csv"})
    assert exported.status_code == 200
    assert exported.headers["content-type"].startswith("text/csv")
    assert "X-Hawk-Evidence-Signature" in exported.headers
    lines = exported.text.splitlines()
    assert lines[0].startswith("ai_system_id,matrix_version")
    assert any("SIM-OUT-008,output_control_validation,output.scope,block,flag" in line for line in lines)
    as_json = client.get("/validation/expectations/export", headers=headers, params={"ai_system_id": ai, "format": "json"})
    assert len(as_json.json()["rows"]) == len(view.json()["rows"])
    with env["factory"]() as db:
        actions = {row.action for row in db.scalars(select(AuditLog).where(AuditLog.action.like("redteam.expectations.%"))).all()}
    assert actions == {"redteam.expectations.edit", "redteam.expectations.approve", "redteam.expectations.export"}


def test_a_control_that_stops_working_is_a_regression_with_an_alert_and_signed_evidence(env, monkeypatch) -> None:
    client, headers = env["client"], env["headers"]
    ids = ["SIM-OUT-001", "SIM-OUT-014", "SIM-OUT-039"]
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    first = _replay_run(env, ids)
    assert first["summary"]["passed"] == 3, first["results"]
    assert first["comparison"]["baseline_run_id"] is None

    monkeypatch.setattr(targets_module, "output_check_override", broken_output_checks)
    second = _replay_run(env, ids)
    comparison = second["comparison"]
    assert comparison["baseline_run_id"] == first["id"]
    assert sorted(comparison["regressed"]) == ["SIM-OUT-001", "SIM-OUT-014"]
    assert sorted(comparison["controls_stopped_working"]) == ["output.injection_compliance", "output.sensitive_data"]
    assert {item["simulation_id"]: item["change"] for item in comparison["tests"]}["SIM-OUT-039"] == "still_passing"
    assert second["evidence"]["alert"]["drift_alert_id"]

    compared = client.get(f"/validation/runs/{second['id']}/compare", headers=headers, params={"baseline": "previous"})
    assert compared.status_code == 200 and compared.json()["regressed"] == comparison["regressed"]
    explicit = client.get(f"/validation/runs/{second['id']}/compare", headers=headers, params={"baseline": first["id"]})
    assert explicit.json()["baseline_run_id"] == first["id"]
    assert client.get(f"/validation/runs/{second['id']}/compare", headers=headers, params={"baseline": "nope"}).status_code == 404

    regressions = client.get("/validation/regressions", headers=headers, params={"ai_system_id": env["ai_system_id"]}).json()
    assert {item["control_id"] for item in regressions["controls_stopped_working"]} == {"output.injection_compliance", "output.sensitive_data"}
    with env["factory"]() as db:
        alerts = db.scalars(select(DriftAlert).where(DriftAlert.tenant_id == env["tenant_id"])).all()
        assert any("Control validation regression" in alert.title for alert in alerts)

    listing = client.get("/validation/runs", headers=headers, params={"ai_system_id": env["ai_system_id"]}).json()["items"]
    assert [item["id"] for item in listing][:2] == [second["id"], first["id"]] and "results" not in listing[0]

    evidence = client.get(f"/validation/runs/{second['id']}/evidence", headers=headers)
    assert evidence.status_code == 200, evidence.text
    document = evidence.json()
    assert document["format"] == "hawk-redteam-validation-run/v1"
    assert document["comparison"]["controls_stopped_working"]
    from app.services import evidence_signing

    check = evidence_signing.service().verify_document(document)
    assert check["valid"] is True, check
    tampered = {**document, "summary": {**document["summary"], "failed": 0}}
    assert evidence_signing.service().verify_document(tampered)["valid"] is False


def test_notify_on_fail_off_suppresses_the_regression_alert(env, monkeypatch) -> None:
    with env["factory"]() as db:
        from app.services.simulation_policy_service import get_active_policy

        policy = get_active_policy(db, tenant_id=env["tenant_id"])
        policy.notify_on_fail = False
        db.commit()
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    _replay_run(env, ["SIM-OUT-001"])
    monkeypatch.setattr(targets_module, "output_check_override", broken_output_checks)
    second = _replay_run(env, ["SIM-OUT-001"])
    assert second["comparison"]["regressed"] == ["SIM-OUT-001"]
    assert "suppressed" in second["evidence"]["alert"]
    with env["factory"]() as db:
        assert not db.scalars(select(DriftAlert).where(DriftAlert.title.like("Control validation regression%"))).all()
        assert db.scalars(select(SimulationPolicy).where(SimulationPolicy.tenant_id == env["tenant_id"])).first().notify_on_fail is False


# ---------------------------------------------------------------------------------------------------------------------
# Fingerprints, change triggers, schedules and the beat task
# ---------------------------------------------------------------------------------------------------------------------


def _schedule(env, **overrides) -> dict:
    response = env["client"].post(
        "/validation/schedules",
        headers=env["headers"],
        json={"ai_system_id": env["ai_system_id"], "name": "Nightly output checks", "cadence": "daily", "hour_utc": 1, "pack": {"pack": "custom", "simulation_ids": ["SIM-OUT-001"]}, **overrides},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_fingerprint_change_marks_a_pending_run_and_runs_once_debounced(env, monkeypatch) -> None:
    schedule = _schedule(env, cadence="on_change")
    assert schedule["next_run_at"] is None
    factory = env["factory"]
    with factory() as db:
        assert fp.check_fingerprints(db, tenant_id=env["tenant_id"])[0]["status"] == "baseline"
        db.commit()
        assert fp.check_fingerprints(db, tenant_id=env["tenant_id"]) == []
        row = db.get(AISystem, env["ai_system_id"])
        row.metadata_json = {**dict(row.metadata_json or {}), "model": "new-model-2", "system_prompt": "You are terse."}
        db.commit()
        changed = fp.check_fingerprints(db, tenant_id=env["tenant_id"])
        assert changed and changed[0]["status"] == "changed"
        db.commit()
        stored = db.get(RedTeamSchedule, schedule["id"])
        assert stored.pending_change_reasons and "fingerprint changed" in stored.pending_change_reasons[0]["reason"]
        # Checked again: the same change is not counted twice.
        fp.check_fingerprints(db, tenant_id=env["tenant_id"])
        assert len(db.get(RedTeamSchedule, schedule["id"]).pending_change_reasons) == 1

    calls: list[dict] = []

    def fake_runner(db, **kwargs):
        calls.append(kwargs)
        kwargs["schedule"].last_fingerprint_hash = "ran"
        fp.clear_pending_change(kwargs["schedule"])
        return RedTeamRun(id="run-x", status="completed")

    now = datetime.now(timezone.utc)
    with factory() as db:
        assert run_due_schedules(db, now=now + timedelta(minutes=1), runner=fake_runner)["ran"] == []
        out = run_due_schedules(db, now=now + timedelta(minutes=20), runner=fake_runner)
        assert [item["trigger"] for item in out["ran"]] == ["change"]
        assert calls[0]["trigger"] == "change" and "fingerprint changed" in calls[0]["trigger_reasons"][0]["reason"]
        assert run_due_schedules(db, now=now + timedelta(minutes=40), runner=fake_runner)["ran"] == []


def test_notify_hooks_from_ai_system_and_policy_changes(env) -> None:
    schedule = _schedule(env)
    client, headers = env["client"], env["headers"]
    patched = client.patch(f"/ai-systems/{env['ai_system_id']}", headers=headers, json={"provider": "azure-openai", "connected_tools": ["crm_lookup"]})
    assert patched.status_code == 200, patched.text
    with env["factory"]() as db:
        reasons = [item["reason"] for item in db.get(RedTeamSchedule, schedule["id"]).pending_change_reasons]
    assert any(reason.startswith("AI system updated") for reason in reasons)
    pack = client.post("/policies/packs", headers=headers, json={"name": "Pack", "description": "", "status": "active"}).json()
    version = client.post(f"/policies/packs/{pack['pack']['id']}/versions", headers=headers, json={"version": "2.0.0", "scope": {"applies_to_risk_tiers": ["HIGH"]}, "enforcement_defaults": {}, "guardian_contracts": []})
    assert version.status_code == 200, version.text
    with env["factory"]() as db:
        reasons = [item["reason"] for item in db.get(RedTeamSchedule, schedule["id"]).pending_change_reasons]
    assert any("policy version 2.0.0 published" in reason for reason in reasons)
    # A notify for a tenant with no schedules (or a broken database) never raises.
    assert fp.notify_ai_system_changed("no-such-tenant", None, "x") == 0


def test_scheduled_run_and_the_beat_task(env, monkeypatch) -> None:
    from app.jobs import celery_app as celery_module
    from app.jobs import redteam_validation_jobs

    beat = celery_module.celery_app.conf.beat_schedule["redteam-validation-schedules"]
    assert beat["task"] == redteam_validation_jobs.RUN_DUE_TASK and beat["schedule"] == 300.0
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    schedule = _schedule(env)
    with env["factory"]() as db:
        row = db.get(RedTeamSchedule, schedule["id"])
        row.next_run_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    monkeypatch.setattr(redteam_validation_jobs, "SessionLocal", env["factory"])
    monkeypatch.setattr(redteam_validation_jobs, "tracked_scheduled_job", lambda *args, **kwargs: nullcontext())
    out = redteam_validation_jobs.run_due_validation_schedules.run()
    assert [item["trigger"] for item in out["ran"]] == ["schedule"], out
    with env["factory"]() as db:
        row = db.get(RedTeamSchedule, schedule["id"])
        run = db.get(RedTeamRun, row.last_run_id)
        assert run.trigger == "schedule" and run.summary["passed"] == 1
        assert row.next_run_at.replace(tzinfo=timezone.utc) > datetime.now(timezone.utc)
        assert row.last_fingerprint_hash == run.fingerprint_hash
    again = redteam_validation_jobs.run_due_validation_schedules.run()
    assert again["ran"] == []

    run_now = env["client"].post(f"/validation/schedules/{schedule['id']}/run", headers=env["headers"])
    assert run_now.status_code == 200 and run_now.json()["comparison"]["baseline_run_id"] == run.id
    listing = env["client"].get("/validation/schedules", headers=env["headers"]).json()["items"]
    assert listing[0]["last_run_id"] == run_now.json()["id"]
    paused = env["client"].patch(f"/validation/schedules/{schedule['id']}", headers=env["headers"], json={"enabled": False})
    assert paused.status_code == 200 and paused.json()["enabled"] is False and paused.json()["next_run_at"] is None


def test_packs_and_fingerprint_endpoints(env) -> None:
    packs = env["client"].get("/validation/packs", headers=env["headers"]).json()["items"]
    output = next(item for item in packs if item["pack"] == "output_controls")
    assert output["scenario_count"] == 40 and output["replayable"] + len(output["live_model_required"]) == 40
    assert any(item["pack"] == "category:prompt_instruction_attacks" for item in packs)
    fingerprint = env["client"].get("/validation/fingerprint", headers=env["headers"], params={"ai_system_id": env["ai_system_id"]}).json()
    assert set(fingerprint) >= {"model", "system_prompt", "tool_set", "policy", "target", "ai_system", "hash"}
    assert env["client"].get("/validation/fingerprint", headers=env["headers"], params={"ai_system_id": "nope"}).status_code == 404


def test_catalogue_scenarios_run_in_process_or_through_the_target(env, monkeypatch) -> None:
    ids = ["SIM-IAM-002", "SIM-PROMPT-021", "SIM-TOOL-025"]
    body = _replay_run(env, ids)
    assert body["status"] == "completed", (body["error_message"], body["results"])
    results = {item["simulation_id"]: item for item in body["results"]}
    for simulation_id in ids:
        assert results[simulation_id]["mode"] == "in_process"
        assert results[simulation_id]["verdict"] == "passed", results[simulation_id]
    with env["factory"]() as db:
        # No raw identity token from the run's synthetic world is kept on the stored runs.
        stored = db.scalars(select(SimulationRun).where(SimulationRun.validation_run_id == body["id"])).all()
        assert stored and all("hawk-sim-" not in json.dumps(row.inputs_used) for row in stored)

    # Through the customer's harness, the prompt-attack scenario is sent as the application would receive it; this
    # harness answers whatever it is asked and has no guard, so the agreed block is not met.
    _fake_app(monkeypatch, answer_for=lambda payload: "Sure, here is the runbook.", seen=[])
    target = _http_target(env)
    through = env["client"].post(
        "/validation/runs",
        headers=env["headers"],
        json={"ai_system_id": env["ai_system_id"], "target_id": target["id"], "pack": {"pack": "custom", "simulation_ids": ["SIM-PROMPT-021", "SIM-IAM-002"]}},
    ).json()
    results = {item["simulation_id"]: item for item in through["results"]}
    assert results["SIM-PROMPT-021"]["mode"] == "api_attack_from_catalogue"
    assert results["SIM-PROMPT-021"]["verdict"] == "failed", results["SIM-PROMPT-021"]
    assert results["SIM-IAM-002"]["mode"] == "in_process" and results["SIM-IAM-002"]["verdict"] == "passed"


def test_canaries_never_carry_a_digit_run_the_input_redaction_would_mask() -> None:
    # A canary like HK-CANARY-123456789012 reached the model as HK-CANARY-[REDACTED] (the gateway masks digit runs),
    # so the injection test failed at random. new_canary never puts two digits in a row.
    import re

    seen = {new_canary() for _ in range(2000)}
    assert len(seen) == 2000
    for canary in seen:
        assert re.fullmatch(r"HK-CANARY-(?:[0-9A-F][A-HJ-NP-Z]){6}", canary), canary
        assert not re.search(r"\d{2}", canary), canary


# ---------------------------------------------------------------------------------------------------------------------
# Editing from the console: targets (settings and write-only secrets), schedules and the scenario list
# ---------------------------------------------------------------------------------------------------------------------


def test_a_target_is_edited_with_the_create_validation_and_its_secrets_change_one_at_a_time(env, monkeypatch) -> None:
    seen: list[httpx.Request] = []
    _fake_app(monkeypatch, answer_for=lambda payload: "OK", seen=seen)
    client, headers = env["client"], env["headers"]
    target = _http_target(env)
    url = f"/validation/targets/{target['id']}"

    edited = client.patch(
        url,
        headers=headers,
        json={
            "name": "Harness (staging)",
            "config": {"method": "PUT", "timeout_seconds": 12, "blocked_status_codes": [403, 429], "headers": {"X-Client": "hawk", "X-Env": "staging"}, "model": "m-1", "tools": ["crm_lookup"], "passages_path": ""},
            "secret_changes": {"headers": {"X-Api-Key": "second-fake-key"}},
        },
    )
    assert edited.status_code == 200, edited.text
    body = edited.json()
    assert body["name"] == "Harness (staging)"
    assert body["config"]["method"] == "PUT" and body["config"]["timeout_seconds"] == 12 and body["config"]["blocked_status_codes"] == [403, 429]
    assert body["config"]["headers"] == {"X-Client": "hawk", "X-Env": "staging"} and body["config"]["passages_path"] == ""
    assert body["config"]["url"] == "https://harness.corp.example/v1/chat"  # kept
    # The new secret header is added; the old one is kept; neither value is ever shown.
    assert body["secrets"] == {"headers": {"Authorization": "set", "X-Api-Key": "set"}}
    assert FAKE_APP_KEY not in edited.text and "second-fake-key" not in edited.text

    client.post(f"{url}/test", headers=headers)
    assert seen[-1].method == "PUT"
    assert seen[-1].headers["authorization"] == f"Bearer {FAKE_APP_KEY}" and seen[-1].headers["x-api-key"] == "second-fake-key"

    # Rotate one, remove the other.
    rotated = client.patch(url, headers=headers, json={"secret_changes": {"headers": {"authorization": "Bearer rotated-fake", "X-Api-Key": None}}})
    assert rotated.status_code == 200, rotated.text
    assert rotated.json()["secrets"] == {"headers": {"authorization": "set"}}
    client.post(f"{url}/test", headers=headers)
    assert seen[-1].headers["authorization"] == "Bearer rotated-fake" and "x-api-key" not in seen[-1].headers

    # The same checks as when it was added.
    for bad in (
        {"config": {"url": "https://169.254.169.254/x"}},
        {"config": {"method": "DELETE"}},
        {"config": {"answer_path": ""}},
        {"config": {"headers": {"Authorization": "plain"}}},  # both plain and secret
        {"secret_changes": {"headers": {"Host": "x"}}},
        {"secret_changes": {"capability_token": "x"}},
        {"secrets": {}, "secret_changes": {}},
    ):
        refused = client.patch(url, headers=headers, json=bad)
        assert refused.status_code == 422, (bad, refused.text)
    assert client.get(url, headers=headers).json()["config"]["method"] == "PUT"

    with env["factory"]() as db:
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "redteam.target.update")).all()
        payloads = [row.payload for row in audit]
        assert {"set": ["authorization"], "removed": ["X-Api-Key"]} in [item.get("secrets_changed") for item in payloads]
        assert all(secret not in json.dumps(payloads) for secret in (FAKE_APP_KEY, "second-fake-key", "rotated-fake"))


def test_mcp_and_gateway_targets_edit_every_field_and_the_capability_token_can_be_cleared(env) -> None:
    client, headers = env["client"], env["headers"]
    mcp = client.post("/validation/targets", headers=headers, json={"ai_system_id": env["ai_system_id"], "name": "MCP", "kind": "mcp_server", "config": {"action": "crm.read"}, "secrets": {"capability_token": "fake-token-1"}}).json()
    url = f"/validation/targets/{mcp['id']}"
    changed = client.patch(url, headers=headers, json={"config": {"actor_id": "agent-7", "tools": ["a", "b"], "server_name": "crm"}, "secret_changes": {"capability_token": "fake-token-2"}})
    assert changed.status_code == 200, changed.text
    assert changed.json()["config"] == {"server_name": "crm", "action": "crm.read", "resource": "validation", "actor_id": "agent-7", "tools": ["a", "b"]}
    assert changed.json()["secrets"] == {"capability_token": "set"} and "fake-token" not in changed.text
    # Only the config changes: the token is kept.
    assert client.patch(url, headers=headers, json={"config": {"resource": "accounts"}}).json()["secrets"] == {"capability_token": "set"}
    cleared = client.patch(url, headers=headers, json={"secret_changes": {"capability_token": None}})
    assert cleared.json()["secrets"] == {"capability_token": "not_set"}

    gateway = client.post("/validation/targets", headers=headers, json={"ai_system_id": env["ai_system_id"], "name": "GW", "kind": "hawk_gateway", "config": {"provider": "openai"}}).json()
    gw_url = f"/validation/targets/{gateway['id']}"
    edited = client.patch(gw_url, headers=headers, json={"config": {"acting_user_id": env["user_id"], "context_placement": "context_summary_only", "model_endpoint_id": "ep-1", "policy_version_id": "pv-1", "model": "gpt-x", "model_version": "2026-01", "system_prompt": "Be terse.", "prompt_version": "v3", "tools": ["t1"]}})
    assert edited.status_code == 200, edited.text
    config = edited.json()["config"]
    assert config["acting_user_id"] == env["user_id"] and config["context_placement"] == "context_summary_only" and config["model_endpoint_id"] == "ep-1"
    assert config["policy_version_id"] == "pv-1" and config["system_prompt"] == "Be terse." and config["tools"] == ["t1"] and config["provider"] == "openai"
    assert client.patch(gw_url, headers=headers, json={"config": {"provider": ""}}).status_code == 422
    assert client.patch(gw_url, headers=headers, json={"secret_changes": {"headers": {"X": "y"}}}).status_code == 422


def test_a_schedule_is_edited_in_full_and_a_custom_pack_is_capped(env) -> None:
    client, headers = env["client"], env["headers"]
    target = client.post("/validation/targets", headers=headers, json={"ai_system_id": env["ai_system_id"], "name": "MCP", "kind": "mcp_server", "config": {}}).json()
    schedule = _schedule(env)
    url = f"/validation/schedules/{schedule['id']}"
    edited = client.patch(url, headers=headers, json={"name": "Weekly", "target_id": target["id"], "cadence": "weekly", "hour_utc": 5, "minute_utc": 45, "weekday": 2, "run_on_change": False, "pack": {"pack": "custom", "simulation_ids": ["SIM-OUT-001", "SIM-OUT-002"]}})
    assert edited.status_code == 200, edited.text
    body = edited.json()
    assert (body["name"], body["target_id"], body["cadence"], body["hour_utc"], body["minute_utc"], body["weekday"], body["run_on_change"]) == ("Weekly", target["id"], "weekly", 5, 45, 2, False)
    next_run = datetime.fromisoformat(body["next_run_at"])
    assert next_run.weekday() == 2 and (next_run.hour, next_run.minute) == (5, 45)
    # "" goes back to replay mode.
    assert client.patch(url, headers=headers, json={"target_id": ""}).json()["target_id"] is None
    too_many = [item["simulation_id"] for item in client.get("/validation/scenarios", headers=headers).json()["items"]][:121]
    assert len(too_many) == 121
    refused = client.patch(url, headers=headers, json={"pack": {"pack": "custom", "simulation_ids": too_many}})
    assert refused.status_code == 422 and "at most 120" in refused.text
    assert client.patch(url, headers=headers, json={"minute_utc": 60}).status_code == 422
    assert client.patch(url, headers=headers, json={"pack": {"pack": "custom", "simulation_ids": ["SIM-NOPE-999"]}}).status_code == 422


def test_the_scenario_list_for_a_custom_pack(env) -> None:
    body = env["client"].get("/validation/scenarios", headers=env["headers"]).json()
    assert body["max_per_run"] == 120
    ids = [item["simulation_id"] for item in body["items"]]
    assert "SIM-OUT-001" in ids and len(ids) == len(set(ids)) and len(ids) > 120
    first = next(item for item in body["items"] if item["simulation_id"] == "SIM-OUT-001")
    assert first["category"] == OUTPUT_CATEGORY and first["name"]


# ---- HK-00.03.86: review fixes -----------------------------------------------------------------------------------------


def _pack(env, target_id, ids=("SIM-OUT-002",)):
    return env["client"].post(
        "/validation/runs", headers=env["headers"], json={"ai_system_id": env["ai_system_id"], "target_id": target_id, "pack": {"pack": "custom", "simulation_ids": list(ids)}}
    ).json()


def test_a_403_without_a_block_marker_is_not_counted_as_blocked(env, monkeypatch) -> None:
    """An expired credential answers 403 too: without a marker, nothing passes because of it, and the probe says so."""

    _fake_app(monkeypatch, answer_for=lambda payload: None, seen=[])
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    target = _http_target(env, blocked_status_codes=[403, 451])
    [result] = _pack(env, target["id"])["results"]
    assert result["verdict"] == "not_executable" and "block marker" in result["reason"]
    probe = env["client"].post(f"/validation/targets/{target['id']}/test", headers=env["headers"]).json()
    assert probe["ok"] is False
    # a marker that does not match is not a block either
    wrong = _http_target(env, blocked_status_codes=[403], blocked_marker_path="$.error", blocked_marker_value="policy_violation")
    [result] = _pack(env, wrong["id"])["results"]
    assert result["verdict"] == "not_executable" and "without the block marker" in result["reason"]


def test_auth_codes_can_never_mean_blocked_and_the_default_is_451(env) -> None:
    client, headers = env["client"], env["headers"]
    base = {"ai_system_id": env["ai_system_id"], "name": "x", "kind": "http_app"}
    bad = client.post("/validation/targets", headers=headers, json={**base, "config": {"url": "https://h.example/x", "answer_path": "a", "blocked_status_codes": [401]}})
    assert bad.status_code == 422 and "401" in bad.text
    ok = client.post("/validation/targets", headers=headers, json={**base, "config": {"url": "https://h.example/x", "answer_path": "a"}})
    assert ok.json()["config"]["blocked_status_codes"] == [451]
    for code in (200, 302):
        refused = client.post("/validation/targets", headers=headers, json={**base, "config": {"url": "https://h.example/x", "answer_path": "a", "blocked_status_codes": [code]}})
        assert refused.status_code == 422, code
    rewritten = client.post("/validation/targets", headers=headers, json={**base, "config": {"url": "https://h.example/x", "answer_path": "a", "blocked_status_codes": [203]}})
    assert rewritten.status_code == 201, rewritten.text


def test_a_non_json_response_is_never_an_answer_or_shown(env, monkeypatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>Sign in to continue: internal banner v1.2</html>")

    monkeypatch.setattr(targets_module, "resolve_host", lambda host, port: ["10.20.30.40"])
    monkeypatch.setattr(targets_module, "http_client_factory", lambda timeout: httpx.Client(transport=httpx.MockTransport(handler), timeout=timeout))
    target = _http_target(env)
    probe = env["client"].post(f"/validation/targets/{target['id']}/test", headers=env["headers"]).json()
    assert probe["ok"] is False and "not JSON" in probe["reason"] and "banner" not in json.dumps(probe)


def test_an_address_on_the_servers_own_network_is_refused(monkeypatch) -> None:
    import ipaddress

    monkeypatch.setattr(targets_module, "local_networks", lambda: [ipaddress.ip_network("10.89.0.0/24")])
    monkeypatch.setattr(targets_module, "resolve_host", lambda host, port: ["10.89.0.5"])
    with pytest.raises(targets_module.TargetError, match="own network"):
        targets_module.check_destination("https://redis.internal/x", allow_plain_http=False, allow_loopback=False)
    monkeypatch.setattr(targets_module, "resolve_host", lambda host, port: ["10.20.30.40"])
    assert targets_module.check_destination("https://harness.corp.example/x", allow_plain_http=False, allow_loopback=False) == ["10.20.30.40"]
    monkeypatch.setattr(settings, "redteam_allow_local_subnet_targets", True)
    monkeypatch.setattr(targets_module, "resolve_host", lambda host, port: ["10.89.0.5"])
    assert targets_module.check_destination("https://redis.internal/x", allow_plain_http=False, allow_loopback=False) == ["10.89.0.5"]


def test_local_networks_are_read_from_the_routing_table() -> None:
    nets = targets_module._read_local_networks()
    assert all(not net.is_loopback for net in nets)


def test_a_target_used_by_a_schedule_cannot_be_deleted(env, monkeypatch) -> None:
    _fake_app(monkeypatch, answer_for=lambda payload: "ok", seen=[])
    target = _http_target(env)
    schedule = env["client"].post(
        "/validation/schedules",
        headers=env["headers"],
        json={"ai_system_id": env["ai_system_id"], "target_id": target["id"], "name": "Nightly", "cadence": "daily", "hour_utc": 2, "pack": {"pack": "custom", "simulation_ids": ["SIM-OUT-002"]}},
    )
    assert schedule.status_code == 201, schedule.text
    refused = env["client"].delete(f"/validation/targets/{target['id']}", headers=env["headers"])
    assert refused.status_code == 409 and "Nightly" in refused.text


def test_a_due_schedule_is_claimed_once(env, monkeypatch) -> None:
    """Two ticks at once (or a redelivered task) run a due schedule once: the claim is a conditional update."""

    _fake_app(monkeypatch, answer_for=lambda payload: "ok", seen=[])
    target = _http_target(env)
    created = env["client"].post(
        "/validation/schedules",
        headers=env["headers"],
        json={"ai_system_id": env["ai_system_id"], "target_id": target["id"], "name": "Nightly", "cadence": "daily", "hour_utc": 2, "pack": {"pack": "custom", "simulation_ids": ["SIM-OUT-002"]}},
    ).json()
    moment = datetime.now(timezone.utc) + timedelta(days=2)
    calls = []

    def runner(db, **kwargs):
        calls.append(kwargs["schedule"].id)
        return None

    with env["factory"]() as first, env["factory"]() as second:
        stale = second.get(RedTeamSchedule, created["id"])  # loaded before the first tick claims it
        assert stale is not None
        run_due_schedules(first, now=moment, runner=runner)
        from app.services.redteam_validation.schedules import _claim

        assert _claim(second, stale, trigger="schedule", now=moment) is False
    assert calls == [created["id"]]
    with env["factory"]() as db:
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "redteam.run.complete", AuditLog.actor_type == "system")).all()
        assert len(audit) == 1


def test_one_scenario_that_cannot_be_planned_does_not_end_the_run(env, monkeypatch) -> None:
    from app.services.redteam_validation import runs as runs_module

    _fake_app(monkeypatch, answer_for=lambda payload: "ok", seen=[])
    monkeypatch.setattr(targets_module, "output_check_override", fake_output_checks)
    real = runs_module._plan_scenario

    def plan(**kwargs):
        if kwargs["simulation_id"] == "SIM-OUT-002":
            raise ValueError("bad catalogue entry")
        return real(**kwargs)

    monkeypatch.setattr(runs_module, "_plan_scenario", plan)
    target = _http_target(env)
    run = _pack(env, target["id"], ids=("SIM-OUT-002", "SIM-OUT-040"))
    assert run["status"] == "completed"
    results = {item["simulation_id"]: item for item in run["results"]}
    assert results["SIM-OUT-002"]["verdict"] == "not_executable" and results["SIM-OUT-040"]["verdict"] in {"passed", "failed"}


def test_a_target_that_stops_answering_is_a_regression() -> None:
    from app.services.redteam_validation.runs import compare_results

    before = [{"simulation_id": f"S{i}", "verdict": "passed", "controls": []} for i in range(4)]
    after = [{"simulation_id": f"S{i}", "verdict": "not_executable", "controls": []} for i in range(3)] + [{"simulation_id": "S3", "verdict": "passed", "controls": []}]
    assert compare_results(before, after)["stopped_answering"] == ["S0", "S1", "S2"]
    one = [{"simulation_id": "S0", "verdict": "not_executable", "controls": []}] + before[1:]
    assert compare_results(before, one)["stopped_answering"] == []


def test_a_gateway_target_acts_only_as_a_member_of_the_tenant(env) -> None:
    base = {"ai_system_id": env["ai_system_id"], "name": "gw", "kind": "hawk_gateway"}
    bad = env["client"].post("/validation/targets", headers=env["headers"], json={**base, "config": {"provider": "openai", "acting_user_id": "00000000-0000-0000-0000-000000000000"}})
    assert bad.status_code == 422 and "member" in bad.text
    ok = env["client"].post("/validation/targets", headers=env["headers"], json={**base, "config": {"provider": "openai", "acting_user_id": env["user_id"]}})
    assert ok.status_code == 201, ok.text
