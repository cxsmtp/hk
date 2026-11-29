"""The 15-minute AI Exposure QuickScan (Console → QuickScan; app/services/quickscan_service.py, migrations 0108 and 0112).

- ``quickscan_runs``: one scan of a tenant: who asked, when it ran, how it was dispatched (the worker or inline), its
  scores and every check's result. Results hold counts, names of apps, hosts and categories, never the content of a
  prompt, a file or a secret.
- ``quickscan_fixes``: each "Fix now" applied from a run's finding: which run and check it came from, what it changed
  and who applied it (the audit log has the same entry, ``quickscan.fix.applied``).
- ``quickscan_fix_previews``: the dry run a fix that changes something is applied from (confirm=true and its id; good
  for 15 minutes and one use).
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, DateTime, ForeignKey, Index, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import UUIDPrimaryKeyMixin
from app.db.session import Base


class QuickScanRun(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "quickscan_runs"
    __table_args__ = (Index("idx_quickscan_runs_tenant_created", "tenant_id", "created_at"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    # queued | running | completed | failed
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued", server_default="queued")
    # worker | inline: where it ran (inline when the worker cannot be reached, and in tests).
    dispatch: Mapped[str] = mapped_column(String(16), nullable=False, default="worker", server_default="worker")
    requested_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    requested_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    # The run before this one (for the before/after comparison).
    previous_run_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    pillars: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    checks: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class QuickScanFix(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "quickscan_fixes"
    __table_args__ = (Index("idx_quickscan_fixes_tenant_run", "tenant_id", "run_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    run_id: Mapped[str] = mapped_column(ForeignKey("quickscan_runs.id", ondelete="CASCADE"), nullable=False)
    check_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    params: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    outcome: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    applied_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    applied_by_email: Mapped[str] = mapped_column(String(320), nullable=False, default="", server_default="")
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class QuickScanFixPreview(Base, UUIDPrimaryKeyMixin):
    """The dry run of a fix that changes something (migration 0112). Applying it takes confirm=true and this id; it is
    good for 15 minutes and for one use."""

    __tablename__ = "quickscan_fix_previews"
    __table_args__ = (Index("idx_quickscan_fix_previews_tenant_run", "tenant_id", "run_id"),)

    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    run_id: Mapped[str] = mapped_column(ForeignKey("quickscan_runs.id", ondelete="CASCADE"), nullable=False)
    check_id: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    # The plain-language lines the person confirmed.
    changes: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    requested_by: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Set once, when the fix is applied with this preview.
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    fix_id: Mapped[Optional[str]] = mapped_column(String(36), nullable=True)
