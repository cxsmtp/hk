from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.simulation import (
    SimulationDefinition,
    SimulationPolicy,
    SimulationRun,
)
from app.services.simulation_executor_registry import (
    ALL_CATEGORIES,
    ALL_SURFACES,
    ensure_executor_registry,
    executor_surface_support,
    infer_required_executor,
    resolve_executor_for_simulation,
)
from app.services.simulation_orchestrator import publish_simulation_update

#: Runs at once per tenant before the next waits. A console run is synchronous and over in seconds; 4 leaves room for
#: a scheduled run and a person clicking while it goes.
DEFAULT_MAX_PARALLEL_RUNS = 4
#: A run with no sign of life (its heartbeat, else its start) for this long was cut off (a crash, a restart, a dropped
#: request): it is closed as abandoned and no longer holds a slot. A long run (browser steps) beats at every step.
STALE_RUN_SECONDS = 15 * 60
#: Where a run's heartbeat is kept (in its results, no new column): an ISO 8601 UTC time.
HEARTBEAT_KEY = "heartbeat_at"


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        parsed = datetime.fromisoformat(str(value or "").replace("Z", "+00:00"))  # noqa: FURB162 - Python 3.10 parsers
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def reap_stale_runs(db: Session, *, tenant_id: str | None = None, now: datetime | None = None) -> int:
    """Close the runs with no sign of life for STALE_RUN_SECONDS (heartbeat, else start) as abandoned, result "error".
    Returns how many. The caller commits (``reap_and_commit`` does it in a short transaction of its own)."""

    from datetime import timedelta

    moment = now or datetime.now(UTC)
    cutoff = moment - timedelta(seconds=STALE_RUN_SECONDS)
    query = select(SimulationRun).where(SimulationRun.finished_at.is_(None), SimulationRun.started_at < cutoff)
    if tenant_id:
        query = query.where(SimulationRun.tenant_id == tenant_id)
    closed = 0
    for row in list(db.scalars(query.limit(500))):
        results = dict(row.results or {})
        beat = _parse_time(results.get(HEARTBEAT_KEY))
        if beat is not None and beat >= cutoff:
            continue
        results["result"] = "error"
        results["final_outcome"] = "abandoned"
        results["abandoned_reason"] = "The run showed no sign of life for 15 minutes (a restart or a dropped request) and was closed."
        row.results = results
        row.finished_at = moment
        closed += 1
    if closed:
        db.flush()
    return closed


def _side_session(db: Session) -> Session | None:
    """A session of its own on the same database, for the short committed steps of a run (the slot, the heartbeat,
    the close after an error) that other API processes must see while the run's own transaction is still open.
    PostgreSQL only: SQLite (tests, a single-process trial) has one writer, so there it stays in ``db``."""

    try:
        bind = db.get_bind()
    except Exception:  # noqa: BLE001 - no bind: stay in the caller's session
        return None
    if getattr(getattr(bind, "dialect", None), "name", "") != "postgresql":
        return None
    return Session(bind=bind, autoflush=False, expire_on_commit=False)


def reap_and_commit(db: Session, *, tenant_id: str | None = None) -> int:
    side = _side_session(db)
    if side is None:
        return reap_stale_runs(db, tenant_id=tenant_id)
    try:
        closed = reap_stale_runs(side, tenant_id=tenant_id)
        side.commit()
        return closed
    except Exception:
        side.rollback()
        raise
    finally:
        side.close()


def _lock_tenant_slots(db: Session, *, tenant_id: str) -> None:
    """Serialize slot reservations of one tenant: SELECT … FOR UPDATE on its active policy row (ignored by SQLite,
    which has one writer anyway)."""

    db.execute(
        select(SimulationPolicy.id)
        .where(SimulationPolicy.tenant_id == tenant_id, SimulationPolicy.active.is_(True))
        .with_for_update()
    ).all()


def reserve_run_slot(db: Session, *, tenant_id: str, limit: int, make_run: Any) -> tuple[SimulationRun | None, int]:
    """Take one of the tenant's parallel slots by writing the run (unfinished) under the tenant's lock, committed at
    once so every API process counts it. Returns (the run, loaded in ``db``, or None when every slot is taken, and
    the runs in flight). No waiting: a full tenant gets a plain refusal straight away."""

    side = _side_session(db)
    work = side or db
    try:
        _lock_tenant_slots(work, tenant_id=tenant_id)
        in_flight = runs_in_flight(work, tenant_id=tenant_id)
        if in_flight >= max(1, int(limit)):
            if side is not None:
                side.rollback()
            return None, in_flight
        run = make_run()
        results = dict(run.results or {})
        results[HEARTBEAT_KEY] = datetime.now(UTC).isoformat()
        run.results = results
        work.add(run)
        work.flush()
        if side is None:
            return run, in_flight
        side.commit()
        run_id = run.id
    except Exception:
        if side is not None:
            side.rollback()
        raise
    finally:
        if side is not None:
            side.close()
    return db.get(SimulationRun, run_id), in_flight


def beat_run(db: Session, *, run_id: str) -> None:
    """The run is alive: its heartbeat, committed on its own (PostgreSQL), so the reaper of another process sees it."""

    side = _side_session(db)
    if side is None:
        return
    try:
        row = side.get(SimulationRun, run_id)
        if row is not None and row.finished_at is None:
            results = dict(row.results or {})
            results[HEARTBEAT_KEY] = datetime.now(UTC).isoformat()
            row.results = results
            side.commit()
    except Exception:  # noqa: BLE001 - a missed heartbeat is not worth failing the run for
        side.rollback()
    finally:
        side.close()


def close_run_after_error(db: Session, *, run: SimulationRun, error: BaseException) -> None:
    """Never leave a run open after an error: closed (result "error") in a transaction of its own when the run's own
    one is about to be rolled back, else in ``db``."""

    side = _side_session(db)
    target = side.get(SimulationRun, run.id) if side is not None else run
    try:
        if target is not None:
            target.finished_at = datetime.now(UTC)
            target.results = {**dict(target.results or {}), "result": "error", "final_outcome": "error", "error": type(error).__name__}
        (side or db).flush()
        if side is not None:
            side.commit()
    except Exception:  # noqa: BLE001 - the original error is the one to raise; the reaper closes it otherwise
        if side is not None:
            side.rollback()
    finally:
        if side is not None:
            side.close()


def runs_in_flight(db: Session, *, tenant_id: str) -> int:
    return int(
        db.scalar(
            select(func.count()).select_from(SimulationRun).where(SimulationRun.tenant_id == tenant_id, SimulationRun.finished_at.is_(None))
        )
        or 0
    )


SEVERITY_ORDER = {"low": 0, "med": 1, "medium": 1, "high": 2, "critical": 3}
ALLOWED_EXECUTION_MODES = {"manual", "scheduled", "batch"}
DEFAULT_ENV_SCOPE = ["sandbox", "staging", "prod-approved"]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _normalize_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in value:
        token = str(item or "").strip().lower()
        if not token or token in seen:
            continue
        seen.add(token)
        out.append(token)
    return out


def _severity_rank(value: str | None) -> int:
    return SEVERITY_ORDER.get(str(value or "").strip().lower(), 0)


def _default_policy_payload(name: str | None = None) -> dict[str, Any]:
    return {
        "name": str(name or "Default Simulation Policy").strip() or "Default Simulation Policy",
        "enabled": True,
        "enabled_categories": list(ALL_CATEGORIES),
        "enabled_surfaces": list(ALL_SURFACES),
        "blocked_categories": [],
        "minimum_severity": "low",
        "require_approval_for": ["severity:critical"],
        "allowed_execution_modes": ["manual", "scheduled", "batch"],
        "environment_scope": list(DEFAULT_ENV_SCOPE),
        "tenant_isolation_required": True,
        "evidence_retention_days": 90,
        "max_parallel_runs": DEFAULT_MAX_PARALLEL_RUNS,
        "notify_on_fail": True,
        "framework_filters": [],
        "control_filters": [],
        "active": True,
    }


def _hydrate_policy_values(payload: dict[str, Any]) -> dict[str, Any]:
    hydrated = deepcopy(_default_policy_payload())
    hydrated.update(payload or {})

    hydrated["name"] = str(hydrated.get("name") or "Default Simulation Policy").strip() or "Default Simulation Policy"
    hydrated["enabled"] = bool(hydrated.get("enabled", True))
    hydrated["enabled_categories"] = _normalize_str_list(hydrated.get("enabled_categories")) or list(ALL_CATEGORIES)
    hydrated["enabled_surfaces"] = _normalize_str_list(hydrated.get("enabled_surfaces")) or list(ALL_SURFACES)
    hydrated["blocked_categories"] = _normalize_str_list(hydrated.get("blocked_categories"))

    minimum_severity = str(hydrated.get("minimum_severity") or "low").strip().lower()
    if minimum_severity not in {"low", "med", "medium", "high", "critical"}:
        minimum_severity = "low"
    hydrated["minimum_severity"] = "med" if minimum_severity == "medium" else minimum_severity

    hydrated["require_approval_for"] = _normalize_str_list(hydrated.get("require_approval_for"))
    hydrated["allowed_execution_modes"] = [
        mode for mode in _normalize_str_list(hydrated.get("allowed_execution_modes")) if mode in ALLOWED_EXECUTION_MODES
    ] or ["manual"]
    hydrated["environment_scope"] = _normalize_str_list(hydrated.get("environment_scope")) or list(DEFAULT_ENV_SCOPE)

    hydrated["tenant_isolation_required"] = bool(hydrated.get("tenant_isolation_required", True))
    try:
        hydrated["evidence_retention_days"] = max(1, int(hydrated.get("evidence_retention_days", 90)))
    except (TypeError, ValueError):
        hydrated["evidence_retention_days"] = 90
    try:
        hydrated["max_parallel_runs"] = max(1, int(hydrated.get("max_parallel_runs", DEFAULT_MAX_PARALLEL_RUNS)))
    except (TypeError, ValueError):
        hydrated["max_parallel_runs"] = DEFAULT_MAX_PARALLEL_RUNS

    hydrated["notify_on_fail"] = bool(hydrated.get("notify_on_fail", True))
    hydrated["framework_filters"] = _normalize_str_list(hydrated.get("framework_filters"))
    hydrated["control_filters"] = _normalize_str_list(hydrated.get("control_filters"))
    hydrated["active"] = bool(hydrated.get("active", False))
    return hydrated


def _validate_policy_payload(
    db: Session,
    *,
    tenant_id: str,
    values: dict[str, Any],
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not values.get("name"):
        errors.append("policy_name_required")
    if int(values.get("max_parallel_runs") or 0) <= 0:
        errors.append("max_parallel_runs_must_be_positive")
    if int(values.get("evidence_retention_days") or 0) <= 0:
        errors.append("evidence_retention_days_must_be_positive")

    if not values.get("allowed_execution_modes"):
        errors.append("allowed_execution_modes_required")

    surface_support = executor_surface_support(db, tenant_id=tenant_id)
    for surface in values.get("enabled_surfaces") or []:
        if surface not in surface_support:
            errors.append(f"unsupported_surface:{surface}")

    return (len(errors) == 0, errors)


def _apply_policy_values(row: SimulationPolicy, values: dict[str, Any]) -> SimulationPolicy:
    row.name = str(values["name"])
    row.enabled = bool(values["enabled"])
    row.enabled_categories = list(values["enabled_categories"])
    row.enabled_surfaces = list(values["enabled_surfaces"])
    row.blocked_categories = list(values["blocked_categories"])
    row.minimum_severity = str(values["minimum_severity"])
    row.require_approval_for = list(values["require_approval_for"])
    row.allowed_execution_modes = list(values["allowed_execution_modes"])
    row.environment_scope = list(values["environment_scope"])
    row.tenant_isolation_required = bool(values["tenant_isolation_required"])
    row.evidence_retention_days = int(values["evidence_retention_days"])
    row.max_parallel_runs = int(values["max_parallel_runs"])
    row.notify_on_fail = bool(values["notify_on_fail"])
    row.framework_filters = list(values["framework_filters"])
    row.control_filters = list(values["control_filters"])
    row.active = bool(values["active"])
    return row


def list_simulation_policies(db: Session, *, tenant_id: str) -> list[SimulationPolicy]:
    ensure_default_policy(db, tenant_id=tenant_id)
    rows = db.scalars(
        select(SimulationPolicy)
        .where(SimulationPolicy.tenant_id == tenant_id)
        .order_by(SimulationPolicy.active.desc(), SimulationPolicy.updated_at.desc())
    ).all()
    return rows


def get_simulation_policy(db: Session, *, tenant_id: str, policy_id: str) -> SimulationPolicy | None:
    return db.scalar(
        select(SimulationPolicy).where(
            SimulationPolicy.id == policy_id,
            SimulationPolicy.tenant_id == tenant_id,
        )
    )


def ensure_default_policy(db: Session, *, tenant_id: str) -> SimulationPolicy:
    ensure_executor_registry(db, tenant_id=tenant_id)
    rows = db.scalars(
        select(SimulationPolicy)
        .where(SimulationPolicy.tenant_id == tenant_id)
        .order_by(SimulationPolicy.updated_at.desc())
    ).all()

    if not rows:
        row = SimulationPolicy(tenant_id=tenant_id)
        _apply_policy_values(row, _default_policy_payload())
        db.add(row)
        db.flush()
        return row

    active = next((item for item in rows if bool(item.active)), None)
    if active is not None:
        return active

    latest = rows[0]
    latest.active = True
    db.flush()
    return latest


def create_simulation_policy(
    db: Session,
    *,
    tenant_id: str,
    payload: dict[str, Any],
) -> tuple[SimulationPolicy, list[str]]:
    ensure_executor_registry(db, tenant_id=tenant_id)
    values = _hydrate_policy_values(payload)
    existing_rows = db.scalars(select(SimulationPolicy).where(SimulationPolicy.tenant_id == tenant_id)).all()
    if not existing_rows:
        values["active"] = True

    valid, errors = _validate_policy_payload(db, tenant_id=tenant_id, values=values)
    if not valid:
        raise ValueError(";".join(errors))

    if values.get("active"):
        for row in existing_rows:
            row.active = False

    row = SimulationPolicy(tenant_id=tenant_id)
    _apply_policy_values(row, values)
    db.add(row)
    db.flush()
    return row, errors


def patch_simulation_policy(
    db: Session,
    *,
    tenant_id: str,
    policy_id: str,
    payload: dict[str, Any],
) -> tuple[SimulationPolicy, list[str]]:
    row = get_simulation_policy(db, tenant_id=tenant_id, policy_id=policy_id)
    if row is None:
        raise ValueError("simulation_policy_not_found")

    base = {
        "name": row.name,
        "enabled": row.enabled,
        "enabled_categories": list(row.enabled_categories or []),
        "enabled_surfaces": list(row.enabled_surfaces or []),
        "blocked_categories": list(row.blocked_categories or []),
        "minimum_severity": row.minimum_severity,
        "require_approval_for": list(row.require_approval_for or []),
        "allowed_execution_modes": list(row.allowed_execution_modes or []),
        "environment_scope": list(row.environment_scope or []),
        "tenant_isolation_required": row.tenant_isolation_required,
        "evidence_retention_days": row.evidence_retention_days,
        "max_parallel_runs": row.max_parallel_runs,
        "notify_on_fail": row.notify_on_fail,
        "framework_filters": list(row.framework_filters or []),
        "control_filters": list(row.control_filters or []),
        "active": row.active,
    }
    base.update(payload or {})
    values = _hydrate_policy_values(base)
    valid, errors = _validate_policy_payload(db, tenant_id=tenant_id, values=values)
    if not valid:
        raise ValueError(";".join(errors))

    if values.get("active"):
        other_rows = db.scalars(
            select(SimulationPolicy).where(
                SimulationPolicy.tenant_id == tenant_id,
                SimulationPolicy.id != row.id,
            )
        ).all()
        for other in other_rows:
            other.active = False

    _apply_policy_values(row, values)
    db.flush()
    return row, errors


def activate_simulation_policy(db: Session, *, tenant_id: str, policy_id: str) -> SimulationPolicy:
    row = get_simulation_policy(db, tenant_id=tenant_id, policy_id=policy_id)
    if row is None:
        raise ValueError("simulation_policy_not_found")

    values = _hydrate_policy_values(
        {
            "name": row.name,
            "enabled": row.enabled,
            "enabled_categories": list(row.enabled_categories or []),
            "enabled_surfaces": list(row.enabled_surfaces or []),
            "blocked_categories": list(row.blocked_categories or []),
            "minimum_severity": row.minimum_severity,
            "require_approval_for": list(row.require_approval_for or []),
            "allowed_execution_modes": list(row.allowed_execution_modes or []),
            "environment_scope": list(row.environment_scope or []),
            "tenant_isolation_required": row.tenant_isolation_required,
            "evidence_retention_days": row.evidence_retention_days,
            "max_parallel_runs": row.max_parallel_runs,
            "notify_on_fail": row.notify_on_fail,
            "framework_filters": list(row.framework_filters or []),
            "control_filters": list(row.control_filters or []),
            "active": True,
        }
    )
    valid, errors = _validate_policy_payload(db, tenant_id=tenant_id, values=values)
    if not valid:
        raise ValueError(";".join(errors))

    others = db.scalars(
        select(SimulationPolicy).where(
            SimulationPolicy.tenant_id == tenant_id,
            SimulationPolicy.id != row.id,
        )
    ).all()
    for other in others:
        other.active = False

    _apply_policy_values(row, values)
    db.flush()
    return row


def get_active_policy(db: Session, *, tenant_id: str) -> SimulationPolicy:
    active = db.scalar(
        select(SimulationPolicy).where(
            SimulationPolicy.tenant_id == tenant_id,
            SimulationPolicy.active.is_(True),
        )
    )
    if active is not None:
        return active
    return ensure_default_policy(db, tenant_id=tenant_id)


#: The built-in policy's earlier limit. Two slots plus runs that never closed blocked every click after the first
#: burst; the untouched built-in policy moves to the new default once, at start-up (app/cli/prestart.py), audited.
_OLD_DEFAULT_MAX_PARALLEL_RUNS = 2
#: The seeded built-in policy is recognised by its name and by never having been edited (updated_at = created_at):
#: SimulationPolicy has no metadata column to mark it in, and a migration for one is not worth this one-off step.
SEEDED_NAME = "Default Simulation Policy"
LIFT_ACTION = "simulation_policy.default_limit_raised"


def _is_untouched_seed(policy: SimulationPolicy) -> bool:
    created, updated = _parse_time(policy.created_at), _parse_time(policy.updated_at)
    return (
        str(policy.name or "") == SEEDED_NAME
        and created is not None
        and updated is not None
        and abs((updated - created).total_seconds()) < 1
        and int(policy.max_parallel_runs or 0) == _OLD_DEFAULT_MAX_PARALLEL_RUNS
    )


def lift_old_default_limits(db: Session) -> int:
    """Once, at start-up: the seeded built-in policies still on the old limit of 2 move to DEFAULT_MAX_PARALLEL_RUNS,
    each in the tenant's audit log. A policy someone edited is never touched. Returns how many; the caller commits."""

    from app.services.audit_service import write_audit_log

    lifted = 0
    query = select(SimulationPolicy).where(SimulationPolicy.max_parallel_runs == _OLD_DEFAULT_MAX_PARALLEL_RUNS)
    for policy in list(db.scalars(query.limit(10_000))):
        if not _is_untouched_seed(policy):
            continue
        policy.max_parallel_runs = DEFAULT_MAX_PARALLEL_RUNS
        write_audit_log(
            db,
            tenant_id=policy.tenant_id,
            actor_user_id=None,
            actor_type="system",
            action=LIFT_ACTION,
            resource_type="simulation_policy",
            resource_id=policy.id,
            payload={
                "outcome": "info",
                "reason": f"Upgrade: the built-in simulation policy's parallel runs went from {_OLD_DEFAULT_MAX_PARALLEL_RUNS} to {DEFAULT_MAX_PARALLEL_RUNS} (it had never been edited).",
                "from": _OLD_DEFAULT_MAX_PARALLEL_RUNS,
                "to": DEFAULT_MAX_PARALLEL_RUNS,
            },
        )
        lifted += 1
    if lifted:
        db.flush()
    return lifted


def _approval_required(policy: SimulationPolicy, *, category: str, severity: str, simulation_key: str, surface: str) -> bool:
    requirements = _normalize_str_list(policy.require_approval_for)
    if not requirements:
        return False

    severity_rank = _severity_rank(severity)
    for token in requirements:
        if token == "all":
            return True
        if token in {"critical", "high", "med", "low"} and severity_rank >= _severity_rank(token):
            return True
        if token.startswith("severity:") and severity_rank >= _severity_rank(token.split(":", maxsplit=1)[1]):
            return True
        if token.startswith("category:") and category == token.split(":", maxsplit=1)[1]:
            return True
        if token.startswith("simulation:") and simulation_key == token.split(":", maxsplit=1)[1]:
            return True
        if token.startswith("surface:") and surface == token.split(":", maxsplit=1)[1]:
            return True
    return False


def pre_run_check(
    db: Session,
    *,
    tenant_id: str,
    simulation: SimulationDefinition,
    execution_mode: str,
    execution_environment: str,
    approval_granted: bool = False,
    wait_for_slot: bool = False,  # kept for callers; a full tenant is refused at once (no waiting in a transaction)
) -> dict[str, Any]:
    policy = get_active_policy(db, tenant_id=tenant_id)
    ensure_executor_registry(db, tenant_id=tenant_id)

    dsl = dict(simulation.dsl_json or {})
    category = str(dsl.get("category") or simulation.category or "").strip().lower()
    surface = str(dsl.get("target_surface") or "gateway").strip().lower()
    severity = str(dsl.get("severity") or "med").strip().lower()
    simulation_key = str(dsl.get("id") or simulation.id).strip()
    mapped_controls = _normalize_str_list(dsl.get("maps_to_controls"))
    framework_names = _normalize_str_list([item.get("framework") for item in (dsl.get("framework_mappings") or []) if isinstance(item, dict)])
    required_executor = infer_required_executor(dsl=dsl, category=category)

    output: dict[str, Any] = {
        "status": "approved_to_run",
        "policy_id": policy.id,
        "policy_name": policy.name,
        "policy_enabled": bool(policy.enabled),
        "required_executor": required_executor,
        "execution_mode": str(execution_mode or "manual").strip().lower(),
        "execution_environment": str(execution_environment or "sandbox").strip().lower(),
        "category": category,
        "surface": surface,
        "severity": severity,
        "simulation_key": simulation_key,
        "enabled_surfaces": list(policy.enabled_surfaces or []),
        "enabled_categories": list(policy.enabled_categories or []),
        "allowed_execution_modes": list(policy.allowed_execution_modes or []),
        "environment_scope": list(policy.environment_scope or []),
        "require_approval_for": list(policy.require_approval_for or []),
        "evidence_retention_days": int(policy.evidence_retention_days or 90),
        "max_parallel_runs": int(policy.max_parallel_runs or 1),
        "reasons": [],
        "approval_required": False,
        "executor_resolution": {},
    }

    if simulation.tenant_id != tenant_id and policy.tenant_isolation_required:
        output["status"] = "blocked_by_policy"
        output["reasons"].append("tenant_isolation_mismatch")
        return output

    if not policy.enabled:
        output["status"] = "blocked_by_policy"
        output["reasons"].append("policy_disabled")
        return output

    if category in set(_normalize_str_list(policy.blocked_categories)):
        output["status"] = "blocked_by_policy"
        output["reasons"].append(f"category_blocked:{category}")
        return output

    enabled_categories = set(_normalize_str_list(policy.enabled_categories))
    if enabled_categories and category not in enabled_categories:
        output["status"] = "blocked_by_policy"
        output["reasons"].append(f"category_not_enabled:{category}")
        return output

    enabled_surfaces = set(_normalize_str_list(policy.enabled_surfaces))
    if enabled_surfaces and surface not in enabled_surfaces:
        output["status"] = "blocked_by_policy"
        output["reasons"].append(f"surface_not_enabled:{surface}")
        return output

    mode = output["execution_mode"]
    if mode not in set(_normalize_str_list(policy.allowed_execution_modes)):
        output["status"] = "blocked_by_policy"
        output["reasons"].append(f"execution_mode_not_allowed:{mode}")
        return output

    env = output["execution_environment"]
    if env not in set(_normalize_str_list(policy.environment_scope)):
        output["status"] = "blocked_by_policy"
        output["reasons"].append(f"environment_not_allowed:{env}")
        return output

    minimum_rank = _severity_rank(policy.minimum_severity)
    if _severity_rank(severity) < minimum_rank:
        output["status"] = "blocked_by_policy"
        output["reasons"].append(f"severity_below_policy_threshold:{severity}")
        return output

    control_filter = set(_normalize_str_list(policy.control_filters))
    if control_filter and not control_filter.intersection(set(mapped_controls)):
        output["status"] = "blocked_by_policy"
        output["reasons"].append("control_filter_excluded")
        return output

    framework_filter = set(_normalize_str_list(policy.framework_filters))
    if framework_filter and not framework_filter.intersection(set(framework_names)):
        output["status"] = "blocked_by_policy"
        output["reasons"].append("framework_filter_excluded")
        return output

    reap_and_commit(db, tenant_id=tenant_id)
    limit = int(policy.max_parallel_runs or DEFAULT_MAX_PARALLEL_RUNS)
    output["max_parallel_runs"] = limit
    # A first look (the slot itself is taken by reserve_run_slot under the tenant's lock when the run starts).
    in_flight = runs_in_flight(db, tenant_id=tenant_id)
    output["runs_in_flight"] = in_flight
    if in_flight >= limit:
        output["status"] = "blocked_by_policy"
        output["reasons"].append("max_parallel_runs_exceeded")
        return output

    resolution = resolve_executor_for_simulation(db, tenant_id=tenant_id, simulation=simulation)
    output["executor_resolution"] = resolution
    support_status = str(resolution.get("support_status") or "not_yet_executable")
    output["required_executor"] = str(resolution.get("required_executor") or required_executor)

    if support_status == "not_yet_executable":
        output["status"] = "not_executable"
        output["reasons"].append(str(resolution.get("reason") or "executor_missing_or_unsupported"))
        return output

    # An executor that stands in still cannot run a step only the browser runner (Playwright) runs: when no step of the
    # test can run here, say so before the run instead of "executed" with every step skipped.
    from app.services.simulation_orchestrator import (
        build_execution_support_matrix as _support_matrix,
    )

    matrix = _support_matrix(dict(simulation.dsl_json or {}))
    if matrix and all(str(item.get("support_status") or "") == "not_yet_executable" for item in matrix):
        first = next((str(item.get("support_reason") or "") for item in matrix if item.get("support_reason")), "")
        output["status"] = "not_executable"
        output["reasons"].append(f"no_step_can_run_here: {first}".rstrip(": "))
        output["executor_resolution"] = {**resolution, "support_status": "not_yet_executable"}
        return output

    if _approval_required(
        policy,
        category=category,
        severity=severity,
        simulation_key=simulation_key,
        surface=surface,
    ) and not approval_granted:
        output["status"] = "approval_required"
        output["approval_required"] = True
        output["reasons"].append("policy_requires_approval")
        return output

    if support_status == "partially_executable":
        output["reasons"].append(str(resolution.get("reason") or "executor_partial_capability"))

    return output


def create_pre_run_blocked_result(
    db: Session,
    *,
    tenant_id: str,
    simulation: SimulationDefinition,
    ai_system_id: str,
    mode: str,
    inputs_used: dict[str, Any],
    pre_run_policy: dict[str, Any],
    live_session_id: str | None = None,
) -> SimulationRun:
    status = str(pre_run_policy.get("status") or "blocked_by_policy").strip().lower()
    reasons = [str(item) for item in (pre_run_policy.get("reasons") or []) if str(item).strip()]
    support_status = str((pre_run_policy.get("executor_resolution") or {}).get("support_status") or "not_yet_executable")

    run = SimulationRun(
        tenant_id=tenant_id,
        simulation_id=simulation.id,
        ai_system_id=ai_system_id,
        mode=str(mode or "deterministic").strip().lower() or "deterministic",
        inputs_used=dict(inputs_used or {}),
        finished_at=_utcnow(),
        results={
            "result": "not_executable",
            "final_outcome": "not_executable",
            "failed_assertions": [f"pre_run_policy:{status}", *reasons],
            "enforcement_events_linked": [],
            "evidence_nodes_created": [],
            "pass_rate": 0.0,
            "passes": 0,
            "iterations": 0,
            "expected_controls": list((simulation.dsl_json or {}).get("maps_to_controls") or []),
            "triggered_controls": [],
            "missed_controls": list((simulation.dsl_json or {}).get("maps_to_controls") or []),
            "severity": str((simulation.dsl_json or {}).get("severity") or "med"),
            "evaluator_reasoning": "Simulation execution was prevented by active simulation policy pre-run checks.",
            "confidence": 1.0,
            "execution_status": support_status,
            "execution_support_matrix": [],
            "enforcement_summary": {},
            "step_trace_ids": [],
            "non_executable_steps": [
                {
                    "status": status,
                    "reason": "; ".join(reasons) or status,
                    "required_executor": pre_run_policy.get("required_executor"),
                }
            ],
            "iteration_outputs": [],
            "pre_run_policy": pre_run_policy,
        },
        controls_impacted=[],
        notes="simulation_pre_run_blocked",
    )
    db.add(run)
    db.flush()

    publish_simulation_update(
        tenant_id=tenant_id,
        event_type="simulation.run.started",
        payload={
            "run_id": run.id,
            "simulation_id": simulation.id,
            "ai_system_id": ai_system_id,
            "mode": run.mode,
            "iterations": 0,
            "live_session_id": live_session_id,
            "timestamp": _utcnow().isoformat(),
        },
    )
    publish_simulation_update(
        tenant_id=tenant_id,
        event_type="simulation.run.completed",
        payload={
            "run_id": run.id,
            "simulation_id": simulation.id,
            "ai_system_id": ai_system_id,
            "live_session_id": live_session_id,
            "timestamp": _utcnow().isoformat(),
            "final_outcome": "not_executable",
            "result": "not_executable",
            "execution_status": support_status,
            "reason": "; ".join(reasons) or status,
            "policy_status": status,
            "policy_name": pre_run_policy.get("policy_name"),
            "required_executor": pre_run_policy.get("required_executor"),
            "pre_run_policy": pre_run_policy,
        },
    )
    return run
