from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, SmallInteger, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class DetectionSettings(Base):
    """Per-tenant DLP and prompt-injection settings (app/services/detection/profile.py).

    ``config`` holds category toggles, custom dictionaries and the injection thresholds. ``fingerprints`` holds the
    exact-data-match sets as salted HMAC digests only, never the values; ``fingerprint_salt`` is the tenant's own
    random salt for them.
    """

    __tablename__ = "detection_settings"

    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    config: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    fingerprint_salt: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    fingerprints: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    revision: Mapped[int] = mapped_column(nullable=False, default=0)
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(320), nullable=False, default="")


class EdmDataset(Base):
    """An exact-data-match dataset of records (app/services/detection/edm_rows.py): which columns were imported and the
    match rule (how many fields of one row must appear together). The cells are in ``edm_fingerprints`` as keyed
    digests only; no value is ever stored.
    """

    __tablename__ = "edm_datasets"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False, default="custom")
    columns: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    min_fields: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    row_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cell_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_cells: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(String(320), nullable=False, default="")


class EdmFingerprint(Base):
    """One cell of an EDM dataset: its row and column, and the keyed digest of its normalised value."""

    __tablename__ = "edm_fingerprints"

    dataset_id: Mapped[str] = mapped_column(String(36), ForeignKey("edm_datasets.id", ondelete="CASCADE"), primary_key=True)
    row_index: Mapped[int] = mapped_column(Integer, primary_key=True)
    column_index: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String(36), nullable=False)
    digest: Mapped[str] = mapped_column(String(32), nullable=False)
