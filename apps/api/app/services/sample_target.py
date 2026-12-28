"""The tenant's built-in sample AI system for the red team's safe tests (POST /simulations/safe-test-target).

It is never an approved AI system: its state is SAMPLE (status ``sample``), it is left out of the inventory, the
compliance checks and the dashboard's metrics, and governance (app/services/governance_guard.py) refuses it everywhere
except inside the simulation runner (``simulation_runner()``), so the gateway never serves real traffic for it.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

SAMPLE_STATUS = "sample"
SAMPLE_GOVERNANCE_STATE = "SAMPLE"
SAMPLE_NAME = "Hawk AI sample test target (sample)"
REFUSED_REASON = "sample_target_outside_simulation"
REFUSED_MESSAGE = "The built-in sample test target is only for the red team's safe tests; it never serves real requests."

_IN_RUNNER: ContextVar[bool] = ContextVar("hawk_simulation_runner", default=False)
_CREATE_LOCK = threading.Lock()


@contextmanager
def creation_lock(db: Any, tenant_id: str) -> Iterator[None]:
    """One sample target per tenant: the tenant's row locked FOR UPDATE (PostgreSQL, across processes), plus a lock in
    this process (SQLite has no row locks; a trial install runs one API process)."""

    from sqlalchemy import select

    from app.db.models.tenant import Tenant

    with _CREATE_LOCK:
        db.execute(select(Tenant.id).where(Tenant.id == tenant_id).with_for_update()).all()
        yield


def is_sample_target(row: Any) -> bool:
    if row is None:
        return False
    meta = getattr(row, "metadata_json", None)
    return bool(isinstance(meta, dict) and meta.get("sample_target") is True) or str(getattr(row, "status", "") or "").lower() == SAMPLE_STATUS


@contextmanager
def simulation_runner() -> Iterator[None]:
    token = _IN_RUNNER.set(True)
    try:
        yield
    finally:
        _IN_RUNNER.reset(token)


def in_simulation_runner() -> bool:
    return _IN_RUNNER.get()


def without_samples(query: Any, model: Any) -> Any:
    """The query without sample targets (inventory, compliance, metrics)."""

    return query.where(model.status != SAMPLE_STATUS)
