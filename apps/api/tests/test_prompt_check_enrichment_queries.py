"""The reads of a prompt check's enrichment, made cheaper without changing what they find.

The anomaly check counts a user's 14 days of runtime events in the database instead of loading them; correlation loads
the window's events only when the event can raise a candidate, only within its scope when no check needs the others,
and without the metadata it never reads. Each is compared here with the way it was computed before. Also: card-number
masking of a row being updated looks at the values set on it, and the behaviour graph reads an event's edges once.
"""

from __future__ import annotations

import ast
import inspect
import itertools
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.models.runtime_intelligence import RuntimeBehaviorEdge, RuntimeEvent
from app.db.models.tenant import Tenant
from app.db.session import Base
from app.services import pci_controls
from app.services.ai_anomaly import service as anomaly
from app.services.runtime_intelligence import runtime_correlation_service as correlation
from app.services.runtime_intelligence.behavior_graph_service import build_behavior_graph_for_event

BIG_METADATA = {
    "ai_action": {"action_id": "a-1", "actor": {"user_id": "u1"}, "notes": "x" * 4000},
    "decision_explanation": {"text": "y" * 2000},
    "crq": {"annualized_loss_expectancy": 10.0},
    "runtime_receipt": {"id": "r"},
}


@pytest.fixture()
def db(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'enrichment_queries.sqlite3'}")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autoflush=False)()
    tenant = Tenant(name="Queries", slug=f"queries-{uuid.uuid4().hex[:8]}")
    session.add(tenant)
    session.commit()
    session.info["tenant_id"] = tenant.id
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _event(db, **fields) -> RuntimeEvent:
    metadata = {**BIG_METADATA, **fields.pop("metadata", {})}
    row = RuntimeEvent(
        event_id=str(uuid.uuid4()),
        tenant_id=db.info["tenant_id"],
        source_surface=fields.pop("source_surface", "browser"),
        event_type=fields.pop("event_type", "browser_interaction_eval"),
        metadata_json=metadata,
        evidence_node_ids=fields.pop("evidence_node_ids", [str(uuid.uuid4())]),
        **fields,
    )
    db.add(row)
    return row


# ---------------------------------------------------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------------------------------------------------


def test_correlation_reads_none_of_the_metadata_it_leaves_out() -> None:
    source = Path(inspect.getsourcefile(correlation)).read_text()
    tree = ast.parse(source)
    constants = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    # Each key appears once, in CORRELATION_UNREAD_METADATA_KEYS itself; any other use would be a read.
    for key in correlation.CORRELATION_UNREAD_METADATA_KEYS:
        assert key in constants
        assert source.count(f'"{key}"') == 1, key


SCOPE_VALUES = [None, "", "a", "b"]


def test_scope_clause_selects_what_scope_match_accepts(db) -> None:
    rows = []
    for ai_system_id, user_id, app_id in itertools.product(SCOPE_VALUES, repeat=3):
        rows.append(_event(db, ai_system_id=ai_system_id, user_id=user_id, app_id=app_id))
    db.commit()
    for event in rows:
        selected = set(
            db.scalars(
                select(RuntimeEvent.event_id).where(
                    RuntimeEvent.tenant_id == event.tenant_id, correlation._scope_match_clause(event)
                )
            )
        )
        expected = {row.event_id for row in rows if correlation._scope_match(row, event)}
        assert selected == expected, (event.ai_system_id, event.user_id, event.app_id)


def _window_events(db) -> list[RuntimeEvent]:
    events = []
    for scope in ({"user_id": "u1"}, {"user_id": "u2"}, {"user_id": "u1", "ai_system_id": "sys-1"}, {"app_id": "app.example"}):
        for _ in range(3):
            events.append(_event(db, event_type="llm_intercept", severity="high", metadata={"decision": "block"}, **scope))
            events.append(
                _event(db, event_type="data_transfer", metadata={"decision": "block", "tool_call_id": "t", "tool_name": f"tool-{len(events) % 4}"}, **scope)
            )
            events.append(_event(db, event_type="mcp_tool_call", metadata={"decision": "deny", "tool_call_id": "t", "tool_name": f"tool-{len(events) % 3}"}, **scope))
            events.append(_event(db, event_type="output_asymmetry", **scope))
            events.append(_event(db, event_type="agent_chain", agent_id="agent-1", metadata={"chain_depth": 5, "parent_agent_id": "p"}, **scope))
            events.append(_event(db, event_type="agent_action", agent_id="agent-1", metadata={"over_scoped_flag": True}, **scope))
            events.append(_event(db, event_type="agent_action", agent_id="agent-1", metadata={"session_validation": {"valid": False}}, **scope))
            events.append(_event(db, event_type="data_transfer_justification", metadata={"justification_present": True, "source_classification_hint": "sensitive", "decision": "allow"}, **scope))
            events.append(_event(db, event_type="prompt_submitted", metadata={"decision": "allow"}, **scope))
    for index in range(4):
        events.append(_event(db, event_type="unknown_ai_detected", app_id=f"unknown-{index}.example"))
    for flag in ("oauth_new_app", "oauth_high_risk_scopes", "abnormal_access_pattern"):
        events.append(_event(db, event_type="oauth_grant", user_id="u3", metadata={"oauth_app_id": "client-9", flag: True}))
    db.commit()
    return events


def _summary(candidates) -> list[tuple]:
    return sorted(
        (c.finding_type, c.severity, c.repeated_count, tuple(sorted(c.evidence_node_ids))) for c in candidates
    )


def test_correlation_finds_what_loading_every_event_found(db, monkeypatch) -> None:
    events = _window_events(db)
    found = {event.event_id: _summary(correlation.correlate_runtime_event(db, event=event)) for event in events}

    def every_event(db, *, event, unscoped):
        return db.scalars(
            select(RuntimeEvent).where(
                RuntimeEvent.tenant_id == event.tenant_id, RuntimeEvent.created_at >= correlation._window_start()
            )
        ).all()

    monkeypatch.setattr(correlation, "_recent_window_events", every_event)
    monkeypatch.setattr(correlation, "_event_needs_window", lambda event: (True, True))
    before = {event.event_id: _summary(correlation.correlate_runtime_event(db, event=event)) for event in events}
    assert found == before
    assert sum(1 for value in found.values() if value) >= 20  # the window raises candidates of most kinds
    assert {c[0] for value in found.values() for c in value} >= {
        "repeated_prompt_injection_attempts",
        "repeated_sensitive_data_attempts",
        "repeated_tool_denials",
        "unknown_ai_adoption_spike",
        "asymmetry_risk_spike",
        "abnormal_agent_chains",
        "AGENT_OVER_SCOPE_RISK",
        "AGENT_SESSION_ANOMALY",
        "AI_SUPPLY_CHAIN_ATTACK",
    }


def test_correlation_of_a_plain_prompt_reads_nothing(db, monkeypatch) -> None:
    event = _event(db, user_id="u1", metadata={"decision": "allow"})
    db.commit()

    def no_read(*_args, **_kwargs):
        raise AssertionError("the window was read")

    monkeypatch.setattr(correlation, "_recent_window_events", no_read)
    assert correlation.correlate_runtime_event(db, event=event) == []


def test_window_events_leave_out_unread_metadata_only(db) -> None:
    event = _event(db, user_id="u1", event_type="llm_intercept", severity="high", metadata={"decision": "block", "reason": "kept"})
    db.commit()
    rows = correlation._recent_window_events(db, event=event, unscoped=False)
    assert [row.event_id for row in rows] == [event.event_id]
    metadata = rows[0].metadata_json
    assert metadata["decision"] == "block" and metadata["reason"] == "kept"
    assert not set(metadata) & set(correlation.CORRELATION_UNREAD_METADATA_KEYS)
    assert rows[0].evidence_node_ids == event.evidence_node_ids


# ---------------------------------------------------------------------------------------------------------------------
# Anomaly baseline
# ---------------------------------------------------------------------------------------------------------------------

NOW = datetime(2026, 11, 20, 10, 30, tzinfo=timezone.utc)


def _history(db, *, far_future: bool = False) -> RuntimeEvent:
    def add(at: datetime, **fields) -> None:
        _event(db, user_id="u1", created_at=at, **fields)

    for day in range(15):
        add(NOW - timedelta(days=day, minutes=5), metadata={"domain": "chatgpt.com"})  # 10:25, same hour of day
        add(NOW - timedelta(days=day, hours=3), app_id="claude.ai")
    add(NOW - timedelta(days=13, hours=7), metadata={"provider": "OldProvider", "tool_name": "old-tool"})
    for minutes in (10, 20, 50, 70):
        add(NOW - timedelta(minutes=minutes), metadata={"domain": "chatgpt.com", "tool_name": "recent-tool"})
    add(NOW + timedelta(minutes=20), metadata={"domain": "chatgpt.com"})  # recorded after the event checked
    add(NOW - timedelta(days=20))  # outside the window
    _event(db, user_id="u2", created_at=NOW - timedelta(minutes=5))  # another user
    if far_future:
        add(NOW + timedelta(days=100))
    current = _event(db, user_id="u1", created_at=NOW, metadata={"domain": "chatgpt.com"})
    db.commit()
    return current


def _reference(db, event: RuntimeEvent, app_name: str, tool_name: str | None) -> tuple:
    """The baseline as it was computed before: every event loaded."""

    now = anomaly._to_utc(event.created_at)
    history = [
        row
        for row in db.scalars(
            select(RuntimeEvent).where(
                RuntimeEvent.tenant_id == event.tenant_id,
                RuntimeEvent.user_id == event.user_id,
                RuntimeEvent.created_at >= now - timedelta(days=14),
            )
        )
        if row.event_id != event.event_id
    ]
    same_hour = sum(1 for row in history if anomaly._to_utc(row.created_at).hour == now.hour)
    last_hour = sum(1 for row in history if anomaly._to_utc(row.created_at) >= now - timedelta(hours=1))
    apps = {anomaly._event_app_name(row, anomaly._event_metadata(row)) for row in history}
    tools = {anomaly._event_tool_name(anomaly._event_metadata(row)) for row in history} - {None}
    return len(history), last_hour, same_hour, app_name in apps, bool(tool_name) and tool_name in tools


@pytest.mark.parametrize("far_future", [False, True])
@pytest.mark.parametrize(
    "app_name,tool_name",
    [
        ("chatgpt.com", None),  # the latest event's app
        ("claude.ai", "recent-tool"),  # among the latest 25
        ("oldprovider", "old-tool"),  # only 13 days ago: the whole window is read
        ("new.example", "new-tool"),  # never used
    ],
)
def test_user_baseline_counts_what_loading_every_event_counted(db, far_future, app_name, tool_name) -> None:
    event = _history(db, far_future=far_future)
    baseline = anomaly._user_baseline(
        db,
        tenant_id=event.tenant_id,
        user_id="u1",
        since=NOW - timedelta(days=14),
        now=NOW,
        exclude_event_id=event.event_id,
        app_name=app_name,
        tool_name=tool_name,
    )
    assert (
        baseline.total,
        baseline.last_hour,
        baseline.same_hour_of_day,
        baseline.app_seen,
        baseline.tool_seen,
    ) == _reference(db, event, app_name, tool_name)
    assert baseline.total >= 30 and baseline.same_hour_of_day >= 14


def test_anomalies_of_a_new_app_and_a_busy_hour(db) -> None:
    event = _history(db)
    event.metadata_json = {**event.metadata_json, "domain": "new.example", "tool_name": "new-tool"}
    for minutes in range(1, 13):
        _event(db, user_id="u1", created_at=NOW - timedelta(minutes=minutes, seconds=30))
    db.commit()
    found = {item["anomaly_type"] for item in anomaly.detect_and_enforce_runtime_anomalies(db, event=event)}
    assert {"app_anomaly", "tool_anomaly", "volume_anomaly"} <= found


# ---------------------------------------------------------------------------------------------------------------------
# Card-number masking of updated rows; the behaviour graph
# ---------------------------------------------------------------------------------------------------------------------


def test_updated_row_masks_the_values_set_and_skips_the_others(db, monkeypatch) -> None:
    pci_controls.install_persistence_guard()
    row = _event(db, user_id="u1", metadata={"note": "nothing here"})
    db.commit()
    stored_metadata = row.metadata_json
    scrubbed: list = []
    real = pci_controls.scrub_pan_value

    def counting(value, **kwargs):
        scrubbed.append(value)
        return real(value, **kwargs)

    monkeypatch.setattr(pci_controls, "scrub_pan_value", counting)
    row.application = "card 4111 1111 1111 1111"
    db.flush()
    assert "4111 1111 1111 1111" not in row.application
    assert not any(value is stored_metadata for value in scrubbed)  # unchanged: not written, not scanned again

    row.metadata_json = {**stored_metadata, "note": "pay with 4111 1111 1111 1111"}
    db.commit()
    db.expire_all()
    assert "4111 1111 1111 1111" not in str(db.get(RuntimeEvent, row.event_id).metadata_json)


def test_behaviour_graph_is_written_once_per_event(db) -> None:
    event = _event(db, user_id="u1", app_id="chatgpt.com", metadata={"domain": "chatgpt.com", "browser_type": "chrome"})
    db.commit()
    first = build_behavior_graph_for_event(db, event=event)
    db.commit()
    count = db.query(RuntimeBehaviorEdge).filter(RuntimeBehaviorEdge.event_id == event.event_id).count()
    assert first and count == len({edge.id for edge in first})
    again = build_behavior_graph_for_event(db, event=event, finding_ids=["finding-1"])
    db.commit()
    assert {edge.id for edge in first} <= {edge.id for edge in again}
    rows = db.scalars(select(RuntimeBehaviorEdge).where(RuntimeBehaviorEdge.event_id == event.event_id)).all()
    keys = [(r.source_node_type, r.source_node_id, r.target_node_type, r.target_node_id, r.relationship_type) for r in rows]
    assert len(keys) == len(set(keys)) and len(rows) > count  # the finding's edges added, nothing twice
