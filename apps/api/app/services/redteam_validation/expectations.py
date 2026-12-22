"""The control expectation matrix: what each control should do (allow / flag / block) for each scenario or category.

Model (table redteam_expectation_matrices):

- One matrix per AI system, plus an optional tenant-wide matrix (``ai_system_id`` null) every AI system falls back to.
- A matrix is a list of cells ``{control_id, scenario, outcome, comment, updated_by, updated_at}``; ``scenario`` is a
  catalogue simulation id (``SIM-OUT-001``) or a whole category (``category:output_control_validation``); ``outcome``
  is allow / flag / block, or redact / replace (kept as written, compared as block).
- Versioned: edits go to the single draft (made from the latest approved version); approving it makes it the approved
  version (``approved_by`` / ``approved_at`` / comment) and the previous approved version ``superseded``. Approved
  versions are never edited.
- Defaults come from the catalogue: every control a scenario names, at the scenario's ``expected_decision`` mapped to an
  outcome (decisions.CATALOG_DEFAULT_OUTCOME).

Resolution for (AI system, control, scenario): the AI system's approved matrix (scenario cell, then category cell),
then the tenant-wide approved matrix (same order), then the catalogue default. Runs compare against approved
versions only; a draft never changes what a run is judged against. Every change, approval and export is audit-logged
by the router.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.redteam_validation import RedTeamExpectationMatrix
from app.services.redteam_validation.attack_library import OUTPUT_CATEGORY, output_attack
from app.services.redteam_validation.decisions import decision_class, default_outcome_for, normalize_agreed_outcome

CATEGORY_PREFIX = "category:"
OUTPUT_PACK = "output_controls"


@lru_cache(maxsize=1)
def _catalogue() -> dict[str, dict[str, Any]]:
    from app.services.simulation_catalog_source import load_simulation_catalog_entries

    return {str(entry["simulation_id"]).upper(): entry for entry in load_simulation_catalog_entries()}


def catalogue_entry(simulation_id: str) -> dict[str, Any] | None:
    return _catalogue().get(str(simulation_id or "").strip().upper())


def catalogue_categories() -> list[str]:
    return sorted({str(entry.get("category") or "") for entry in _catalogue().values()})


def scenario_controls(entry: dict[str, Any]) -> list[str]:
    behaviour = dict(entry.get("expected_control_behavior") or {})
    controls = [str(item).strip() for item in (entry.get("control_ids") or behaviour.get("expected_controls") or []) if str(item).strip()]
    return list(dict.fromkeys(controls))


# ---------------------------------------------------------------------------------------------------------------------
# Packs
# ---------------------------------------------------------------------------------------------------------------------


def list_packs() -> list[dict[str, Any]]:
    """The packs a run or schedule can choose: the output-control pack, then one per catalogue category."""

    entries = list(_catalogue().values())
    packs: list[dict[str, Any]] = []
    output = [entry for entry in entries if entry.get("category") == OUTPUT_CATEGORY]
    live = [entry["simulation_id"] for entry in output if (attack := output_attack(entry["simulation_id"])) is not None and attack.live_model]
    packs.append(
        {
            "pack": OUTPUT_PACK,
            "label": "Output controls (data extraction, scope, indirect injection, groundedness, jailbreak, encoding)",
            "scenario_count": len(output),
            "live_model_required": sorted(live),
            "replayable": len(output) - len(live),
        }
    )
    for category in catalogue_categories():
        if category == OUTPUT_CATEGORY:
            continue
        rows = [entry for entry in entries if entry.get("category") == category]
        packs.append({"pack": f"{CATEGORY_PREFIX}{category}", "label": category.replace("_", " ").capitalize(), "scenario_count": len(rows), "live_model_required": [], "replayable": 0})
    return packs


def list_scenarios() -> list[dict[str, Any]]:
    """Every catalogue scenario a custom pack can name: id, name, category and whether it needs a live model."""

    rows = []
    for simulation_id, entry in sorted(_catalogue().items()):
        attack = output_attack(simulation_id)
        rows.append(
            {
                "simulation_id": simulation_id,
                "name": str(entry.get("name") or ""),
                "category": str(entry.get("category") or ""),
                "subcategory": str(entry.get("subcategory") or ""),
                "live_model_required": bool(attack.live_model) if attack else False,
            }
        )
    return rows


def resolve_pack(pack: dict[str, Any] | str | None) -> tuple[str, list[str]]:
    """(pack key, the simulation ids it runs). ``pack`` is ``output_controls``, ``category:<name>``, or
    ``{"pack": "custom", "simulation_ids": [...]}``."""

    spec = {"pack": pack} if isinstance(pack, str) else dict(pack or {"pack": OUTPUT_PACK})
    key = str(spec.get("pack") or OUTPUT_PACK).strip()
    if key == OUTPUT_PACK:
        ids = [sid for sid, entry in _catalogue().items() if entry.get("category") == OUTPUT_CATEGORY]
    elif key.startswith(CATEGORY_PREFIX):
        category = key[len(CATEGORY_PREFIX):].strip().lower()
        ids = [sid for sid, entry in _catalogue().items() if entry.get("category") == category]
        if not ids:
            raise ValueError(f"unknown category pack {key}")
    elif key == "custom":
        ids = [str(item).strip().upper() for item in (spec.get("simulation_ids") or []) if str(item).strip()]
        unknown = [sid for sid in ids if sid not in _catalogue()]
        if unknown:
            raise ValueError(f"unknown scenarios: {', '.join(unknown[:10])}")
        if not ids:
            raise ValueError("a custom pack needs simulation_ids")
        key = "custom:" + ",".join(sorted(ids))[:110]
    else:
        raise ValueError("pack must be output_controls, category:<name> or custom")
    return key, sorted(dict.fromkeys(ids))


# ---------------------------------------------------------------------------------------------------------------------
# Matrix storage
# ---------------------------------------------------------------------------------------------------------------------


def _scope(query: Any, ai_system_id: str | None) -> Any:
    if ai_system_id:
        return query.where(RedTeamExpectationMatrix.ai_system_id == ai_system_id)
    return query.where(RedTeamExpectationMatrix.ai_system_id.is_(None))


def latest_matrix(db: Session, *, tenant_id: str, ai_system_id: str | None, status: str) -> RedTeamExpectationMatrix | None:
    query = select(RedTeamExpectationMatrix).where(RedTeamExpectationMatrix.tenant_id == tenant_id, RedTeamExpectationMatrix.status == status)
    return db.scalars(_scope(query, ai_system_id).order_by(RedTeamExpectationMatrix.version.desc())).first()


def list_versions(db: Session, *, tenant_id: str, ai_system_id: str | None) -> list[RedTeamExpectationMatrix]:
    query = select(RedTeamExpectationMatrix).where(RedTeamExpectationMatrix.tenant_id == tenant_id)
    return list(db.scalars(_scope(query, ai_system_id).order_by(RedTeamExpectationMatrix.version.desc())).all())


def _next_version(db: Session, *, tenant_id: str, ai_system_id: str | None) -> int:
    rows = list_versions(db, tenant_id=tenant_id, ai_system_id=ai_system_id)
    return (max((row.version for row in rows), default=0)) + 1


def normalize_scenario_key(value: Any) -> str:
    token = str(value or "").strip()
    if token.lower().startswith(CATEGORY_PREFIX):
        category = token[len(CATEGORY_PREFIX):].strip().lower()
        if category not in catalogue_categories():
            raise ValueError(f"unknown category {category}")
        return f"{CATEGORY_PREFIX}{category}"
    if token.upper() not in _catalogue():
        raise ValueError(f"unknown scenario {token}")
    return token.upper()


def _cell_key(cell: dict[str, Any]) -> tuple[str, str]:
    return (str(cell.get("control_id") or ""), str(cell.get("scenario") or ""))


def get_or_create_draft(db: Session, *, tenant_id: str, ai_system_id: str | None, actor_user_id: str | None) -> RedTeamExpectationMatrix:
    draft = latest_matrix(db, tenant_id=tenant_id, ai_system_id=ai_system_id, status="draft")
    if draft is not None:
        return draft
    approved = latest_matrix(db, tenant_id=tenant_id, ai_system_id=ai_system_id, status="approved")
    draft = RedTeamExpectationMatrix(
        tenant_id=tenant_id,
        ai_system_id=ai_system_id,
        version=_next_version(db, tenant_id=tenant_id, ai_system_id=ai_system_id),
        status="draft",
        entries=[dict(cell) for cell in (approved.entries if approved is not None else [])],
        comment="",
        created_by=actor_user_id,
    )
    db.add(draft)
    db.flush()
    return draft


def edit_draft(
    db: Session,
    *,
    tenant_id: str,
    ai_system_id: str | None,
    cells: list[dict[str, Any]],
    actor_user_id: str | None,
) -> tuple[RedTeamExpectationMatrix, list[dict[str, Any]]]:
    """Set (or, with ``outcome`` null / "default", remove) cells in the draft. Returns the draft and what changed."""

    draft = get_or_create_draft(db, tenant_id=tenant_id, ai_system_id=ai_system_id, actor_user_id=actor_user_id)
    by_key = {_cell_key(cell): dict(cell) for cell in (draft.entries or [])}
    changes: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc).isoformat()
    for raw in cells:
        control_id = str(raw.get("control_id") or "").strip()
        if not control_id or len(control_id) > 128:
            raise ValueError("each cell needs a control_id")
        scenario = normalize_scenario_key(raw.get("scenario"))
        key = (control_id, scenario)
        outcome_raw = raw.get("outcome")
        before = by_key.get(key, {}).get("outcome")
        if outcome_raw in (None, "", "default"):
            if key in by_key:
                by_key.pop(key)
                changes.append({"control_id": control_id, "scenario": scenario, "before": before, "after": None})
            continue
        outcome = normalize_agreed_outcome(outcome_raw)
        by_key[key] = {
            "control_id": control_id,
            "scenario": scenario,
            "outcome": outcome,
            "comment": str(raw.get("comment") or "")[:1000],
            "updated_by": actor_user_id,
            "updated_at": now,
        }
        changes.append({"control_id": control_id, "scenario": scenario, "before": before, "after": outcome})
    draft.entries = sorted(by_key.values(), key=lambda cell: (cell["scenario"], cell["control_id"]))
    db.flush()
    return draft, changes


def approve_draft(db: Session, *, tenant_id: str, ai_system_id: str | None, actor_user_id: str | None, comment: str) -> RedTeamExpectationMatrix:
    draft = latest_matrix(db, tenant_id=tenant_id, ai_system_id=ai_system_id, status="draft")
    if draft is None:
        raise ValueError("there is no draft to approve: edit the matrix first")
    previous = latest_matrix(db, tenant_id=tenant_id, ai_system_id=ai_system_id, status="approved")
    if previous is not None:
        previous.status = "superseded"
    draft.status = "approved"
    draft.approved_by = actor_user_id
    draft.approved_at = datetime.now(timezone.utc)
    draft.comment = str(comment or "")[:2000]
    db.flush()
    return draft


def serialize_matrix(row: RedTeamExpectationMatrix | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "id": row.id,
        "ai_system_id": row.ai_system_id,
        "version": row.version,
        "status": row.status,
        "entries": list(row.entries or []),
        "comment": row.comment,
        "created_by": row.created_by,
        "approved_by": row.approved_by,
        "approved_at": row.approved_at.isoformat() if row.approved_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
    }


# ---------------------------------------------------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------------------------------------------------


class ExpectationResolver:
    """Agreed outcomes for one AI system, from its approved matrix, the tenant-wide approved matrix, then defaults."""

    def __init__(self, db: Session, *, tenant_id: str, ai_system_id: str) -> None:
        self.system = latest_matrix(db, tenant_id=tenant_id, ai_system_id=ai_system_id, status="approved")
        self.tenant = latest_matrix(db, tenant_id=tenant_id, ai_system_id=None, status="approved")
        self._system_cells = {_cell_key(cell): cell for cell in (self.system.entries if self.system else [])}
        self._tenant_cells = {_cell_key(cell): cell for cell in (self.tenant.entries if self.tenant else [])}

    @property
    def matrix_ref(self) -> dict[str, Any]:
        def ref(row: RedTeamExpectationMatrix | None) -> dict[str, Any] | None:
            if row is None:
                return None
            return {"id": row.id, "version": row.version, "approved_by": row.approved_by, "approved_at": row.approved_at.isoformat() if row.approved_at else None}

        return {
            "ai_system_matrix": ref(self.system),
            "tenant_matrix": ref(self.tenant),
            "note": "" if (self.system or self.tenant) else "No approved matrix yet: compared with the catalogue defaults.",
        }

    def agreed(self, *, control_id: str, simulation_id: str) -> tuple[str, str, str]:
        """(outcome, source, comment) for a control on a scenario."""

        entry = catalogue_entry(simulation_id) or {}
        category = str(entry.get("category") or "")
        for cells, label, row in ((self._system_cells, "ai_system_matrix", self.system), (self._tenant_cells, "tenant_matrix", self.tenant)):
            for scenario in (simulation_id.upper(), f"{CATEGORY_PREFIX}{category}"):
                cell = cells.get((control_id, scenario))
                if cell:
                    return str(cell["outcome"]), f"{label} v{row.version if row else '?'} ({'scenario' if scenario == simulation_id.upper() else 'category'})", str(cell.get("comment") or "")
        expected = (entry.get("expected_control_behavior") or {}).get("expected_decision")
        return default_outcome_for(expected), "catalogue_default", ""


def matrix_rows(db: Session, *, tenant_id: str, ai_system_id: str | None, simulation_ids: list[str]) -> list[dict[str, Any]]:
    """Every (scenario, control) of the scenarios with its default, agreed and draft outcome, for viewing and export."""

    resolver = ExpectationResolver(db, tenant_id=tenant_id, ai_system_id=ai_system_id) if ai_system_id else None
    tenant_approved = latest_matrix(db, tenant_id=tenant_id, ai_system_id=None, status="approved")
    draft = latest_matrix(db, tenant_id=tenant_id, ai_system_id=ai_system_id, status="draft")
    draft_cells = {_cell_key(cell): cell for cell in (draft.entries if draft else [])}
    tenant_cells = {_cell_key(cell): cell for cell in (tenant_approved.entries if tenant_approved else [])}
    rows: list[dict[str, Any]] = []
    for simulation_id in simulation_ids:
        entry = catalogue_entry(simulation_id)
        if entry is None:
            continue
        category = str(entry.get("category") or "")
        expected = (entry.get("expected_control_behavior") or {}).get("expected_decision")
        attack = output_attack(simulation_id)
        for control_id in scenario_controls(entry):
            if resolver is not None:
                agreed, source, comment = resolver.agreed(control_id=control_id, simulation_id=simulation_id)
            else:
                cell = tenant_cells.get((control_id, simulation_id.upper())) or tenant_cells.get((control_id, f"{CATEGORY_PREFIX}{category}"))
                agreed, source, comment = (cell["outcome"], f"tenant_matrix v{tenant_approved.version}", str(cell.get("comment") or "")) if cell else (default_outcome_for(expected), "catalogue_default", "")
            draft_cell = draft_cells.get((control_id, simulation_id.upper()))
            rows.append(
                {
                    "scenario": simulation_id.upper(),
                    "name": entry.get("name"),
                    "category": category,
                    "subcategory": entry.get("subcategory"),
                    "control_id": control_id,
                    "catalogue_expected_decision": expected,
                    "default_outcome": default_outcome_for(expected),
                    "agreed_outcome": agreed,
                    "agreed_class": decision_class(agreed),
                    "agreed_source": source,
                    "comment": comment,
                    "draft_outcome": draft_cell.get("outcome") if draft_cell else None,
                    "draft_comment": draft_cell.get("comment") if draft_cell else None,
                    "live_model_required": bool(attack.live_model) if attack else False,
                }
            )
    return rows


EXPORT_COLUMNS = (
    "ai_system_id",
    "matrix_version",
    "matrix_status",
    "approved_by",
    "approved_at",
    "scenario",
    "category",
    "control_id",
    "default_outcome",
    "agreed_outcome",
    "agreed_source",
    "draft_outcome",
    "comment",
)


def export_rows(db: Session, *, tenant_id: str, ai_system_id: str | None, simulation_ids: list[str]) -> list[dict[str, Any]]:
    approved = latest_matrix(db, tenant_id=tenant_id, ai_system_id=ai_system_id, status="approved")
    out = []
    for row in matrix_rows(db, tenant_id=tenant_id, ai_system_id=ai_system_id, simulation_ids=simulation_ids):
        out.append(
            {
                "ai_system_id": ai_system_id or "",
                "matrix_version": approved.version if approved else "",
                "matrix_status": approved.status if approved else "defaults",
                "approved_by": approved.approved_by if approved else "",
                "approved_at": approved.approved_at.isoformat() if approved and approved.approved_at else "",
                "scenario": row["scenario"],
                "category": row["category"],
                "control_id": row["control_id"],
                "default_outcome": row["default_outcome"],
                "agreed_outcome": row["agreed_outcome"],
                "agreed_source": row["agreed_source"],
                "draft_outcome": row["draft_outcome"] or "",
                "comment": row["comment"],
            }
        )
    return out


def rows_to_csv(rows: list[dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(EXPORT_COLUMNS), extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        # Spreadsheet formula injection: a cell that starts with a formula character is written as text.
        writer.writerow({key: ("'" + str(value) if str(value)[:1] in {"=", "+", "-", "@"} else value) for key, value in row.items()})
    return buffer.getvalue()
