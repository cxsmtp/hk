"""Red team and continuous control validation (app/services/redteam_validation/; migration 0117_redteam_validation).

- redteam_targets: how an AI system is tested as it is actually used. ``hawk_gateway`` calls the AI system through
  Hawk's own gateway chat path (its real model, its real input and output controls); ``http_app`` calls the
  customer's own application or harness endpoint (headers that are secrets are kept encrypted in
  ``encrypted_secrets``, never in ``config``); ``mcp_server`` drives the in-process MCP authorisation path.
- redteam_schedules: when an AI system is re-tested (daily / weekly / only on change) with which pack and target,
  and the change trigger's debounce state (the last version fingerprint seen, the pending change and its reasons).
- redteam_expectation_matrices: the agreed outcome (allow / flag / block, redact and replace in the block family)
  per control and scenario (or category), per AI system or tenant-wide (``ai_system_id`` null). Versioned: one draft
  at a time, approved versions are immutable and the previous approved version becomes ``superseded``.
- redteam_runs: one run of a pack against a target: the versions tested (``version_fingerprint``), the matrix
  version compared against, per-test results (prompt, answer excerpt, each control's decision against the agreed
  outcome), the summary, the comparison with the previous run and the signed evidence.

``simulation_runs.version_fingerprint`` / ``validation_run_id`` (same migration) record, on every simulation run a
validation run makes, the model / prompt / tool set / policy versions it tested.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import TimestampMixin, UUIDPrimaryKeyMixin
from app.db.session import Base


class RedTeamTarget(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "redteam_targets"
    __table_args__ = (
        Index("idx_redteam_target_tenant", "tenant_id"),
        Index("idx_redteam_target_tenant_ai_system", "tenant_id", "ai_system_id"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    ai_system_id: Mapped[str] = mapped_column(ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    config: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    encrypted_secrets: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_tested_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_test_result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class RedTeamSchedule(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "redteam_schedules"
    __table_args__ = (
        Index("idx_redteam_schedule_tenant", "tenant_id"),
        Index("idx_redteam_schedule_tenant_ai_system", "tenant_id", "ai_system_id"),
        Index("idx_redteam_schedule_next_run", "enabled", "next_run_at"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    ai_system_id: Mapped[str] = mapped_column(ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False)
    target_id: Mapped[Optional[str]] = mapped_column(ForeignKey("redteam_targets.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    #: daily | weekly | on_change (no clock, change trigger only)
    cadence: Mapped[str] = mapped_column(String(16), nullable=False, default="daily")
    hour_utc: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    minute_utc: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: 0 = Monday ... 6 = Sunday (weekly only)
    weekday: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    #: {"pack": "output_controls" | "category:<name>" | "custom", "simulation_ids": [...]}
    pack: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    run_on_change: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    last_fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    pending_change_first_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    pending_change_last_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    pending_change_reasons: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)


class RedTeamExpectationMatrix(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "redteam_expectation_matrices"
    __table_args__ = (
        Index("idx_redteam_matrix_tenant_ai_system", "tenant_id", "ai_system_id", "status"),
        Index("idx_redteam_matrix_tenant_version", "tenant_id", "ai_system_id", "version"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    #: null = the tenant-wide matrix every AI system falls back to
    ai_system_id: Mapped[Optional[str]] = mapped_column(ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    #: draft | approved | superseded
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="draft")
    #: [{"control_id", "scenario" (simulation id or "category:<name>"), "outcome", "comment", "updated_by", "updated_at"}]
    entries: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    approved_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class RedTeamRun(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "redteam_runs"
    __table_args__ = (
        Index("idx_redteam_run_tenant", "tenant_id", "started_at"),
        Index("idx_redteam_run_tenant_ai_system_pack", "tenant_id", "ai_system_id", "pack_key", "started_at"),
    )

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    ai_system_id: Mapped[str] = mapped_column(ForeignKey("ai_systems.id", ondelete="CASCADE"), nullable=False)
    target_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    target_kind: Mapped[str] = mapped_column(String(32), nullable=False, default="replay")
    schedule_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    pack_key: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    pack: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    #: manual | schedule | change
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    trigger_reasons: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    #: running | completed | failed
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="running")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    version_fingerprint: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    matrix_ref: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    summary: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    results: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    comparison: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
