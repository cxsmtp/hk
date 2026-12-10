"""A background policy tightening must not change which pack applies to an AI system.

tighten_enforcement_for_failed_controls (simulation failures, remediation) writes a new version for every active
pack in one transaction. On PostgreSQL those versions share one created_at (now() is the transaction start) and the
same patch bump, so the newest-version rule fell through to the random version id: the guardians of the pack a
person published last stopped applying, at random (the integration harness intercept that expected "block" got
"allow").
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import sessionmaker

from app.db.models.policy import PolicyPack, PolicyVersion
from app.db.session import Base
from app.services.policy_scope_service import _resolve_policy_versions
from app.services.policy_service import (
    get_latest_policy_for_ai_system,
    tighten_enforcement_for_failed_controls,
)


TOKEN_GUARDIAN = {
    "guardian_id": "token_block_guard",
    "enabled": True,
    "trigger": {"conditions": [{"field": "prompt.text", "operator": "contains", "value": "TOKEN"}]},
    "decision": {"on_pass": "allow", "on_fail": "block", "on_uncertain": "warn"},
    "evidence": {"link_to_controls": ["CTRL-INPUT-001"]},
    "control_impact": {"enforcement_strictness_increase": 1},
}
OTHER_GUARDIAN = {
    "guardian_id": "other_guard",
    "enabled": True,
    "trigger": {"conditions": [{"field": "prompt.text", "operator": "contains", "value": "OTHER"}]},
    "decision": {"on_pass": "allow", "on_fail": "warn", "on_uncertain": "warn"},
    "evidence": {"link_to_controls": ["CTRL-INPUT-001"]},
    "control_impact": {"enforcement_strictness_increase": 1},
}
SCOPE = {
    "applies_to_risk_tiers": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
    "applies_to_ai_system_ids": None,
    "applies_to_actor_types": ["human", "agent", "system"],
}
T0 = datetime(2026, 12, 10, 20, 0, tzinfo=timezone.utc)


@pytest.fixture()
def db():
    engine = create_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autoflush=False)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _pack(db, tenant_id: str, name: str) -> PolicyPack:
    pack = PolicyPack(tenant_id=tenant_id, name=name, description="", status="active")
    db.add(pack)
    db.flush()
    return pack


def _version(db, pack: PolicyPack, *, version: str, created_at: datetime, guardian: dict, id: str | None = None,
             contract_extra: dict | None = None) -> PolicyVersion:
    row = PolicyVersion(
        id=id or str(uuid4()), tenant_id=pack.tenant_id, pack_id=pack.id, version=version, created_at=created_at,
        scope=dict(SCOPE), enforcement_defaults={"default_decision": "allow", "escalation": "notify"},
        guardian_contracts=[dict(guardian)],
        contract_json={"version": version, "guardian_contracts": [dict(guardian)], **(contract_extra or {})},
    )
    db.add(row)
    db.flush()
    return row


def _system() -> SimpleNamespace:
    return SimpleNamespace(id=str(uuid4()), risk_tier="HIGH")


def test_tightened_versions_with_one_timestamp_keep_the_latest_published_pack(db) -> None:
    tenant_id = str(uuid4())
    default_pack = _pack(db, tenant_id, "Default AI Safety Pack")
    latest_pack = _pack(db, tenant_id, "Published last")
    _version(db, default_pack, version="1.0.0", created_at=T0, guardian=OTHER_GUARDIAN)
    _version(db, latest_pack, version="1.0.0", created_at=T0 + timedelta(minutes=1), guardian=TOKEN_GUARDIAN)
    # One tightening transaction: one created_at, one patch bump, and an id that sorts the default pack first.
    tightened_at = T0 + timedelta(minutes=2)
    marker = {"tightened_reason": "simulation_fail:x"}
    _version(db, default_pack, version="1.0.1", created_at=tightened_at, guardian=OTHER_GUARDIAN,
             id="ffffffff-ffff-4fff-bfff-ffffffffffff", contract_extra=marker)
    tightened_latest = _version(db, latest_pack, version="1.0.1", created_at=tightened_at, guardian=TOKEN_GUARDIAN,
                                id="00000000-0000-4000-8000-000000000000", contract_extra=marker)

    chosen = get_latest_policy_for_ai_system(db, tenant_id, _system(), "human")

    assert chosen is not None and chosen.id == tightened_latest.id
    assert [g["guardian_id"] for g in chosen.guardian_contracts] == ["token_block_guard"]
    # Scoped rules come from the same version the gateway applies.
    assert [row.id for row in _resolve_policy_versions(db, tenant_id=tenant_id)] == [tightened_latest.id]


def test_a_pack_published_after_a_tightening_still_takes_over(db) -> None:
    tenant_id = str(uuid4())
    older = _pack(db, tenant_id, "Older")
    _version(db, older, version="1.0.0", created_at=T0, guardian=OTHER_GUARDIAN)
    _version(db, older, version="1.0.1", created_at=T0 + timedelta(minutes=5), guardian=OTHER_GUARDIAN,
             contract_extra={"tightened_reason": "remediation:x"})
    newer = _pack(db, tenant_id, "Newer")
    published = _version(db, newer, version="1.0.0", created_at=T0 + timedelta(minutes=6), guardian=TOKEN_GUARDIAN)
    newest_tightened_of_older = _version(db, older, version="1.0.2", created_at=T0 + timedelta(minutes=7),
                                         guardian=OTHER_GUARDIAN, contract_extra={"tightened_reason": "remediation:y"})

    chosen = get_latest_policy_for_ai_system(db, tenant_id, _system(), "human")

    assert chosen is not None and chosen.id == published.id
    assert chosen.id != newest_tightened_of_older.id


def test_tightening_writes_one_version_per_pack_from_the_version_in_force(db) -> None:
    tenant_id = str(uuid4())
    default_pack = _pack(db, tenant_id, "Default AI Safety Pack")
    _version(db, default_pack, version="1.0.0", created_at=T0, guardian=OTHER_GUARDIAN)
    harness = _pack(db, tenant_id, "Harness")
    # The pack's first version (superseded) and the one in force; both 1.0.0, as the harness pack has.
    _version(db, harness, version="1.0.0", created_at=T0 + timedelta(minutes=1), guardian=OTHER_GUARDIAN)
    in_force = _version(db, harness, version="1.0.0", created_at=T0 + timedelta(minutes=2), guardian=TOKEN_GUARDIAN)

    for round_number, escalation_level in enumerate((1, 2, 3)):
        created = tighten_enforcement_for_failed_controls(
            db, tenant_id=tenant_id, control_ids=["CTRL-INPUT-001"], reason=f"simulation_fail:{round_number}",
            escalation_level=escalation_level,
        )
        assert len(created) == 2, "one tightened version per active pack"
        # PostgreSQL stamps every version of one transaction with the same now().
        stamp = T0 + timedelta(minutes=10 + round_number)
        db.execute(update(PolicyVersion).where(PolicyVersion.id.in_(created)).values(created_at=stamp))
        db.flush()
        db.expire_all()

    harness_versions = db.scalars(select(PolicyVersion).where(PolicyVersion.pack_id == harness.id)).all()
    tightened = [row for row in harness_versions if (row.contract_json or {}).get("tightened_reason")]
    assert sorted(row.version for row in tightened) == ["1.0.1", "1.0.2", "1.0.3"]
    assert all(row.guardian_contracts[0]["guardian_id"] == "token_block_guard" for row in tightened)

    chosen = get_latest_policy_for_ai_system(db, tenant_id, _system(), "human")
    assert chosen is not None and chosen.pack_id == harness.id and chosen.version == "1.0.3"
    guardian = chosen.guardian_contracts[0]
    assert guardian["guardian_id"] == "token_block_guard"
    assert guardian["decision"]["on_fail"] == "block"
    assert in_force.id != chosen.id
