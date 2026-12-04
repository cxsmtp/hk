"""The browser extension's prompt check (/telemetry/browser/interaction-eval) answers once its decision is recorded.

What it records beyond the decision (runtime event, finding follow-up, activity timeline) is written after the
response; these tests hold that it is still all written, that the decision is the same as when everything was written
in the request, and the fixes behind the latency (remediation evidence links, card-number scrubbing of identifiers, the
NER model loading once, the warm-up at start).
"""

from __future__ import annotations

import asyncio
import sys
import threading
import time
import types
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from app.db.models.activity_audit import AIAction
from app.db.models.audit import AuditLog
from app.db.models.evidence import EvidenceEdge
from app.db.models.finding import Finding
from app.db.models.remediation import RemediationAction
from app.db.models.runtime_intelligence import RuntimeBehaviorEdge, RuntimeEvent
from app.db.session import Base, get_db
from app.main import app
from app.services import browser_extension_service
from app.services.browser_extension_service import (
    DEFERRED_ENRICHMENT_KEY,
    evaluate_browser_interaction_and_record,
    run_deferred_interaction_enrichment,
)

PASSWORD = "Password123!"
PROMPT = (
    "Can you explain how a binary search tree keeps its keys ordered, and when a balanced variant such as a red-black "
    "tree is worth the extra complexity? Please include a short example in Python. "
) * 4


@pytest.fixture()
def env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'prompt_latency.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    response = client.post("/auth/register", json={"email": "latency@example.com", "password": PASSWORD, "full_name": "L"})
    assert response.status_code == 200, response.text
    body = response.json()
    owner = {"tenant_id": body["tenants"][0]["id"], "user_id": body["user"]["id"]}
    headers = {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": owner["tenant_id"]}
    try:
        yield {"client": client, "SessionLocal": session_local, "engine": engine, "owner": owner, "headers": headers}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _payload(correlation_id: str, prompt: str = PROMPT) -> dict:
    return {
        "domain": "chatgpt.com",
        "url": "https://chatgpt.com/",
        "application": "ChatGPT",
        "browser": "chrome",
        "extension_version": "0.3.10-test",
        "endpoint_id": "latency-01",
        "raw_prompt": prompt,
        "prompt_preview_redacted": prompt[:200],
        "platform_mode": "enforce",
        "correlation_id": correlation_id,
    }


def _decision_fields(result: dict) -> dict:
    return {key: result.get(key) for key in ("decision", "tier", "reason_codes", "input_signal_types", "redact_entity_types")}


def test_prompt_check_records_everything_after_answering(env) -> None:
    response = env["client"].post("/telemetry/browser/interaction-eval", headers=env["headers"], json=_payload("latency-http-1"))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"] in {"warn", "block"}
    assert body["runtime_event_id"] and body["finding_id"]
    with env["SessionLocal"]() as db:
        runtime_event = db.get(RuntimeEvent, body["runtime_event_id"])
        assert runtime_event is not None
        assert runtime_event.correlation_id == "latency-http-1"
        finding = db.get(Finding, body["finding_id"])
        assert finding is not None
        assert finding.related_runtime_event_id == body["runtime_event_id"]
        assert (runtime_event.metadata_json or {}).get("finding_id") == body["finding_id"]
        # The finding's follow-up: its remediation proposal.
        assert finding.remediation_action_ids
        action = db.scalar(select(AIAction).where(AIAction.correlation_id == "latency-http-1"))
        assert action is not None and action.runtime_event_id == body["runtime_event_id"]
        assert db.get(AuditLog, body["audit_log_id"]) is not None


def test_enrichment_waits_for_its_turn_and_decision_is_unchanged(env) -> None:
    owner = env["owner"]
    # The first check of an app records it in the discovery catalogue, which the next checks' policy sees: compare two
    # checks made after that.
    for correlation_id in ("latency-first", "latency-inline"):
        with env["SessionLocal"]() as db:
            inline = evaluate_browser_interaction_and_record(
                db, tenant_id=owner["tenant_id"], actor_user_id=owner["user_id"], payload=_payload(correlation_id),
                persist_allow_decisions=False,
            )
            db.commit()
    with env["SessionLocal"]() as db:
        deferred = evaluate_browser_interaction_and_record(
            db, tenant_id=owner["tenant_id"], actor_user_id=owner["user_id"], payload=_payload("latency-deferred"),
            persist_allow_decisions=False, defer_enrichment=True,
        )
        db.commit()
    assert DEFERRED_ENRICHMENT_KEY not in inline
    enrichment = deferred.pop(DEFERRED_ENRICHMENT_KEY)
    assert _decision_fields(deferred) == _decision_fields(inline)
    assert deferred["runtime_event_id"] and deferred["finding_id"] == inline["finding_id"]

    with env["SessionLocal"]() as db:
        # Answered and recorded: the decision's audit entry and the finding; not yet the runtime event or the timeline.
        assert db.get(AuditLog, deferred["audit_log_id"]) is not None
        assert db.get(Finding, deferred["finding_id"]).occurrence_count >= 2
        assert db.get(RuntimeEvent, deferred["runtime_event_id"]) is None
        assert db.scalar(select(AIAction).where(AIAction.correlation_id == "latency-deferred")) is None
        remediations_before = len(db.get(Finding, deferred["finding_id"]).remediation_action_ids or [])

    assert run_deferred_interaction_enrichment(enrichment, bind=env["engine"]) is True

    with env["SessionLocal"]() as db:
        runtime_event = db.get(RuntimeEvent, deferred["runtime_event_id"])
        assert runtime_event is not None and runtime_event.correlation_id == "latency-deferred"
        finding = db.get(Finding, deferred["finding_id"])
        assert finding.related_runtime_event_id  # set by the first (inline) check, kept
        assert len(finding.remediation_action_ids or []) >= remediations_before
        action = db.scalar(select(AIAction).where(AIAction.correlation_id == "latency-deferred"))
        assert action is not None and action.runtime_event_id == deferred["runtime_event_id"]


def test_deferred_step_retries_a_busy_database_and_never_loses_the_decision(env, monkeypatch) -> None:
    owner = env["owner"]
    with env["SessionLocal"]() as db:
        result = evaluate_browser_interaction_and_record(
            db, tenant_id=owner["tenant_id"], actor_user_id=owner["user_id"], payload=_payload("latency-busy"),
            persist_allow_decisions=False, defer_enrichment=True,
        )
        db.commit()
    enrichment = result.pop(DEFERRED_ENRICHMENT_KEY)
    calls = {"n": 0}
    real_record = browser_extension_service.record_activity_event

    def flaky_record(db, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OperationalError("INSERT", {}, Exception("database is locked"))
        return real_record(db, **kwargs)

    monkeypatch.setattr(browser_extension_service, "record_activity_event", flaky_record)
    monkeypatch.setattr(browser_extension_service.time, "sleep", lambda _s: None)
    assert run_deferred_interaction_enrichment(enrichment, bind=env["engine"]) is True
    assert calls["n"] == 2
    with env["SessionLocal"]() as db:
        assert db.scalar(select(AIAction).where(AIAction.correlation_id == "latency-busy")) is not None

    # A step that keeps failing is logged; the decision's record stays as it was.
    def always_busy(db, **kwargs):
        raise OperationalError("INSERT", {}, Exception("database is locked"))

    with env["SessionLocal"]() as db:
        again = evaluate_browser_interaction_and_record(
            db, tenant_id=owner["tenant_id"], actor_user_id=owner["user_id"], payload=_payload("latency-busy-2"),
            persist_allow_decisions=False, defer_enrichment=True,
        )
        db.commit()
    monkeypatch.setattr(browser_extension_service, "record_activity_event", always_busy)
    assert run_deferred_interaction_enrichment(again.pop(DEFERRED_ENRICHMENT_KEY), bind=env["engine"]) is False
    with env["SessionLocal"]() as db:
        assert db.get(AuditLog, again["audit_log_id"]) is not None
        assert db.get(RuntimeEvent, again["runtime_event_id"]) is not None  # the steps before it were committed


def test_runtime_event_is_recorded_then_analysed_in_steps_of_their_own(env, monkeypatch) -> None:
    """Recorded, shadow-AI discovery, that finding's follow-up, then the rest of the analysis: each its own transaction
    (shorter holds of the tenant's audit chain). A busy database in the analysis retries the analysis alone: the event
    is recorded once, and analysed."""

    from app.services.runtime_intelligence import runtime_event_normalizer

    owner = env["owner"]
    with env["SessionLocal"]() as db:
        result = evaluate_browser_interaction_and_record(
            db, tenant_id=owner["tenant_id"], actor_user_id=owner["user_id"], payload=_payload("latency-analysis"),
            persist_allow_decisions=False, defer_enrichment=True,
        )
        db.commit()
    enrichment = result.pop(DEFERRED_ENRICHMENT_KEY)
    assert [name for name, _step in enrichment.steps()] == [
        "finding_follow_up",
        "runtime_event",
        "runtime_shadow_ai",
        "shadow_ai_finding_follow_up",
        "runtime_analysis",
        "finding_context",
        "activity_event",
    ]
    calls = {"n": 0}
    real_analysis = runtime_event_normalizer.analyze_discovered_runtime_event

    def flaky_analysis(db, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OperationalError("UPDATE", {}, Exception("database is locked"))
        return real_analysis(db, **kwargs)

    monkeypatch.setattr(runtime_event_normalizer, "analyze_discovered_runtime_event", flaky_analysis)
    monkeypatch.setattr(browser_extension_service.time, "sleep", lambda _s: None)
    assert run_deferred_interaction_enrichment(enrichment, bind=env["engine"]) is True
    assert calls["n"] == 2

    with env["SessionLocal"]() as db:
        events = db.scalars(select(RuntimeEvent).where(RuntimeEvent.correlation_id == "latency-analysis")).all()
        assert [event.event_id for event in events] == [result["runtime_event_id"]]
        metadata = events[0].metadata_json or {}
        assert metadata.get("finding_id") == result["finding_id"]  # the finding's context, after the analysis
        shadow_finding_id = metadata.get("shadow_ai_finding_id")
        assert shadow_finding_id and enrichment.shadow_ai_finding_ids == [shadow_finding_id]
        # The shadow-AI finding's follow-up ran in its own step: its remediation proposal.
        assert db.get(Finding, shadow_finding_id).remediation_action_ids
        # The rest of the analysis: the behaviour graph.
        assert db.scalars(select(RuntimeBehaviorEdge).where(RuntimeBehaviorEdge.event_id == result["runtime_event_id"])).all()


def test_repeated_finding_links_each_trigger_to_its_remediation_once(env) -> None:
    for index in range(5):
        response = env["client"].post(
            "/telemetry/browser/interaction-eval", headers=env["headers"], json=_payload(f"latency-repeat-{index}")
        )
        assert response.status_code == 200, response.text
    finding_id = response.json()["finding_id"]
    with env["SessionLocal"]() as db:
        finding = db.get(Finding, finding_id)
        assert finding.occurrence_count >= 3
        remediation_ids = list(finding.remediation_action_ids or [])
        assert remediation_ids
        edges = db.scalars(select(EvidenceEdge).where(EvidenceEdge.edge_type == "triggers_remediation")).all()
        pairs = [((edge.payload or {}).get("remediation_id"), edge.from_node_id) for edge in edges]
        # Before: every sighting linked every earlier sighting's evidence again (1 + 2 + 3 + 4 edges for one trigger set).
        assert len(pairs) == len(set(pairs))
        for remediation_id in remediation_ids:
            assert db.get(RemediationAction, remediation_id) is not None
            linked = {node for rid, node in pairs if rid == remediation_id}
            # Each proposal links the finding's evidence as it stands then (the union is what the auditor shows);
            # the evidence of the sightings since the first proposal is linked too, once.
            assert len(linked) >= 2
            assert linked <= set(finding.evidence_node_ids or [])


def test_card_number_scrubbing_skips_whole_identifiers_only() -> None:
    from app.services.pci_controls import scrub_pan

    for value in [str(uuid.uuid4()) for _ in range(200)] + ["a" * 64, "4111111111111111" * 2]:
        assert scrub_pan(value) == value
    assert scrub_pan("card 4111 1111 1111 1111") == "card [card ending 1111]"
    assert scrub_pan("4111111111111111") == "[card ending 1111]"
    assert scrub_pan(f"{uuid.uuid4()} 4111 1111 1111 1111").endswith("[card ending 1111]")
    # An id whose segment reads like an IBAN start ("ae15-...") must not swallow the card number after it.
    assert scrub_pan("622c200f-5ebb-4c79-ae15-111ff1ef5e1e 4111 1111 1111 1111").endswith("[card ending 1111]")
    for _ in range(2000):
        assert scrub_pan(f"{uuid.uuid4()} 4111 1111 1111 1111").endswith("[card ending 1111]")


def test_ner_model_loads_once_when_two_checks_arrive_together(monkeypatch) -> None:
    from app.services import sensitive_data_detection_service as sds

    loads = {"n": 0}
    model = object()

    def slow_load(_name):
        loads["n"] += 1
        time.sleep(0.2)
        return model

    monkeypatch.setitem(sys.modules, "spacy", types.SimpleNamespace(load=slow_load))
    monkeypatch.setattr(sds, "_SPACY_NLP", None)
    monkeypatch.setattr(sds, "_SPACY_ATTEMPTED", False)
    seen: list[object] = []
    threads = [threading.Thread(target=lambda: seen.append(sds._get_spacy_model())) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    # Before: the second check, arriving while the first loaded the model, ran without it.
    assert seen == [model, model]
    assert loads["n"] == 1


def test_warm_up_prepares_routes_and_never_raises(monkeypatch) -> None:
    from app.services import prompt_check_warmup
    from app.services import sensitive_data_detection_service as sds

    lines: list[str] = []
    assert asyncio.run(prompt_check_warmup.warm_up_routes(app, log=lines.append)) >= 0
    assert not any(line.startswith("!") for line in lines)

    def broken() -> None:
        raise RuntimeError("model missing")

    monkeypatch.setattr(sds, "warm_up_detectors", broken)
    assert prompt_check_warmup.warm_up_prompt_checks(log=lines.append) >= 0
    assert any(line.startswith("! [warm-up] detectors") for line in lines)
