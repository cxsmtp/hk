"""Answer checking (app/services/output_guardrails/; migration 0116_output_guardrails).

- output_guardrail_profiles: one application profile per AI system: what the application is for (purpose, allowed and
  excluded topics), which retrieval sources are approved, the messages shown instead of an answer, what each answer
  check does (off | flag | redact | block | replace), the groundedness threshold and the optional judge model.
- output_check_results: one row per check per checked answer, without any text: the decision, score and method, and
  the model / prompt / policy versions it was made under, so rates can be compared over time and across versions.
- output_drift_settings (migration 0118_output_drift): per AI system, the pinned drift baseline, whether new drift
  asks for a red-team re-run, and the alert state that deduplicates drift alerts.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, JSON, String, Text, UniqueConstraint, false, func, true
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class OutputGuardrailProfile(Base):
    __tablename__ = "output_guardrail_profiles"
    __table_args__ = (UniqueConstraint("tenant_id", "ai_system_id", name="uq_output_guardrail_profile_system"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    ai_system_id: Mapped[str] = mapped_column(String(36), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=true())
    intended_purpose: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    allowed_topics: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    excluded_topics: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    approved_sources: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    scope_message: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    insufficient_information_message: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    actions: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    groundedness_threshold: Mapped[float] = mapped_column(Float, nullable=False, default=0.6, server_default="0.6")
    require_sources: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=false())
    sensitive_allowlist: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    judge: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    revision: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    updated_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class OutputCheckResult(Base):
    __tablename__ = "output_check_results"
    __table_args__ = (
        Index("idx_output_check_results_series", "tenant_id", "ai_system_id", "check_id", "created_at"),
        Index("idx_output_check_results_tenant_time", "tenant_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    ai_system_id: Mapped[str] = mapped_column(String(36), nullable=False)
    check_id: Mapped[str] = mapped_column(String(64), nullable=False)
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    method: Mapped[str] = mapped_column(String(16), nullable=False, default="builtin")
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="api")
    model: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    model_version: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    prompt_version: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    policy_version: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    profile_revision: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    request_id: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    event_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    reason_codes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class OutputDriftSettings(Base):
    """Per AI system: the pinned drift baseline (none = the default rolling baseline), whether new drift asks for a
    red-team re-run, and the alert state that keeps drift alerts deduplicated."""

    __tablename__ = "output_drift_settings"
    __table_args__ = (UniqueConstraint("tenant_id", "ai_system_id", name="uq_output_drift_settings_system"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    ai_system_id: Mapped[str] = mapped_column(String(36), nullable=False)
    # "" = the default baseline (the days just before the current window); "window" = a pinned time window;
    # "version" = the answers made under one model / prompt / policy version before the current window.
    baseline_kind: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    baseline_start: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    baseline_end: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    baseline_field: Mapped[str] = mapped_column(String(32), nullable=False, default="", server_default="")
    baseline_value: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    baseline_note: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    baseline_pinned_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    baseline_pinned_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    baseline_pinned_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    rerun_redteam_on_drift: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default=true())
    alert_state: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    last_summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    last_evaluated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
