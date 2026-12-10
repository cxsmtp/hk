"""Exact data match by record: a tenant imports a CSV of its customer (or patient, or employee) records, chooses the
columns to protect and a match rule ("2 fields of the same record"), and prompts and files are checked against it.

What is kept:

- per dataset: its name, the column names chosen, the match rule and counts (``edm_datasets``);
- per cell: its row and column and a keyed digest of its normalised value (``edm_fingerprints``). The key is
  HMAC-SHA256(server secret, tenant salt): the tenant's random salt (detection_settings.fingerprint_salt) is in the
  database and the server's secret (SECRET_KEY) is not, so a copy of the database alone does not let anyone test
  guesses (a phone number, a name) against the digests. Digests are truncated to 128 bits. No value is stored, logged,
  audited or returned: the CSV is read in memory and dropped.

Matching hashes the candidate values of a text (fingerprints.candidates: tokens, digit runs, names of up to three
words) under the same key and looks them up in an in-memory index of the tenant's enabled datasets, rebuilt only when
the datasets change. A record matches when at least ``min_fields`` of its chosen columns are found in the text: one
common first name is not a leak; a name with its account number is.

The browser extension does not receive the digests (no Bloom filter is sent to browsers): the extension already sends
each prompt and file to the server for its re-check, and that check runs this match. A filter in every browser would
let anyone with the extension test guesses offline, could not be withdrawn once downloaded, and would need the key on
the client.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import threading
import uuid
from dataclasses import dataclass
from typing import Any, Iterable

from sqlalchemy import delete, func, insert, select
from sqlalchemy.orm import Session

from app.services.detection import fingerprints as edm

MAX_DATASETS_PER_TENANT = 20
MAX_COLUMNS = 8
MAX_ROWS_PER_DATASET = 100_000
MAX_CELLS_PER_TENANT = 400_000
MAX_CSV_CHARS = 30_000_000
# The request body an import may send (app/main.py lets this one path past the usual 2 MB): the CSV in JSON, with room.
MAX_UPLOAD_BYTES = 40 * 1024 * 1024
MIN_CELL_CHARS = edm.MIN_VALUE_CHARS
_DIGEST_HEX = 32
_INSERT_CHUNK = 5_000


class EdmError(ValueError):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def tenant_key(salt: str, secret: str | None = None) -> bytes:
    """The tenant's matching key: HMAC-SHA256 of its salt under the server's secret."""
    if secret is None:
        from app.core.config import settings

        secret = str(settings.secret_key or "")
    return hmac.new(secret.encode("utf-8"), b"hawk-edm-records-v1:" + str(salt).encode("utf-8"), hashlib.sha256).digest()


def normalize_cell(value: str) -> str:
    """fingerprints.normalize_value, and a leading "+" dropped (a phone number written "+971 ..." or "971 ...")."""
    return edm.normalize_value(value).lstrip("+")


def cell_digest(key: bytes, normalized: str) -> str:
    return hmac.new(key, normalized.encode("utf-8"), hashlib.sha256).hexdigest()[:_DIGEST_HEX]


def read_csv(text: str, columns: list[str]) -> tuple[list[str], list[list[str]]]:
    """The chosen columns (header names, as written in the file) and, per data row, their cells."""
    sample = text[:4096]
    try:
        dialect: Any = csv.Sniffer().sniff(sample, delimiters=",;\t|") if sample.strip() else csv.excel
    except csv.Error:
        dialect = csv.excel
    reader = csv.reader(io.StringIO(text), dialect)
    header = next(reader, None)
    if not header:
        raise EdmError("the CSV is empty: its first line must name the columns")
    names = [cell.strip() for cell in header]
    lowered = [name.lower() for name in names]
    indexes: list[int] = []
    for column in columns:
        wanted = str(column).strip().lower()
        if wanted not in lowered:
            raise EdmError(f"column {column!r} is not in the CSV's first line")
        index = lowered.index(wanted)
        if index in indexes:
            raise EdmError(f"column {column!r} is chosen twice")
        indexes.append(index)
    rows: list[list[str]] = []
    for row in reader:
        if not any(cell.strip() for cell in row):
            continue
        rows.append([row[i] if i < len(row) else "" for i in indexes])
        if len(rows) > MAX_ROWS_PER_DATASET:
            raise EdmError(f"too many rows: at most {MAX_ROWS_PER_DATASET:,} per dataset", 413)
    return [names[i] for i in indexes], rows


def _view(row: Any) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "category": row.category,
        "columns": list(row.columns or []),
        "min_fields": int(row.min_fields),
        "rows": int(row.row_count),
        "cells": int(row.cell_count),
        "skipped_cells": int(row.skipped_cells),
        "enabled": bool(row.enabled),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "created_by": row.created_by or None,
    }


def list_datasets(db: Session, tenant_id: str) -> list[dict[str, Any]]:
    from app.db.models.detection import EdmDataset

    rows = db.scalars(select(EdmDataset).where(EdmDataset.tenant_id == tenant_id).order_by(EdmDataset.created_at, EdmDataset.id)).all()
    return [_view(row) for row in rows]


def import_dataset(db: Session, tenant_id: str, body: Any, *, by: str) -> dict[str, Any]:
    from app.db.models.detection import EdmDataset, EdmFingerprint
    from app.services.detection import profile as profile_module
    from app.services.detection import settings_service
    from app.services.detection.categories import DOCUMENT_CATEGORIES
    from app.services.detection.profile import utcnow

    if not isinstance(body, dict):
        raise EdmError("send an object with name, csv, columns and min_fields")
    name = str(body.get("name") or "").strip()[:120]
    if not name:
        raise EdmError("name is required")
    category = str(body.get("category") or "custom").strip()
    if category != "custom" and category not in DOCUMENT_CATEGORIES:
        raise EdmError(f"category must be custom or one of {', '.join(DOCUMENT_CATEGORIES)}")
    text = body.get("csv")
    if not isinstance(text, str) or not text.strip():
        raise EdmError("csv (the file's text, its first line naming the columns) is required")
    if len(text) > MAX_CSV_CHARS:
        raise EdmError(f"the CSV is limited to {MAX_CSV_CHARS // 1_000_000} million characters", 413)
    columns = body.get("columns")
    if not isinstance(columns, list) or not columns or len(columns) > MAX_COLUMNS or not all(isinstance(c, str) and c.strip() for c in columns):
        raise EdmError(f"columns must list 1 to {MAX_COLUMNS} column names from the CSV's first line")
    min_fields = body.get("min_fields", min(2, len(columns)))
    if not isinstance(min_fields, int) or isinstance(min_fields, bool) or not 1 <= min_fields <= len(columns):
        raise EdmError(f"min_fields must be 1 to {len(columns)} (the number of columns chosen)")

    existing = db.scalar(select(func.count()).select_from(EdmDataset).where(EdmDataset.tenant_id == tenant_id)) or 0
    if existing >= MAX_DATASETS_PER_TENANT:
        raise EdmError(f"at most {MAX_DATASETS_PER_TENANT} datasets; delete one first", 409)
    names, rows = read_csv(text, columns)
    if not rows:
        raise EdmError("the CSV has no rows under its first line")

    settings_row = settings_service._row(db, tenant_id, create=True)
    if settings_row is None:  # pragma: no cover - created above
        raise EdmError("could not create the settings", 500)
    if not settings_row.fingerprint_salt:
        settings_row.fingerprint_salt = edm.new_salt()
    key = tenant_key(settings_row.fingerprint_salt)

    dataset_id = uuid.uuid4().hex
    cells: list[dict[str, Any]] = []
    skipped = 0
    kept_rows = 0
    for row_index, row in enumerate(rows):
        usable = 0
        for column_index, value in enumerate(row):
            normalized = normalize_cell(value)
            if len(normalized) < MIN_CELL_CHARS:
                skipped += 1
                continue
            usable += 1
            cells.append(
                {"dataset_id": dataset_id, "row_index": row_index, "column_index": column_index, "tenant_id": tenant_id, "digest": cell_digest(key, normalized)}
            )
        kept_rows += 1 if usable else 0
    del rows
    if not cells:
        raise EdmError(f"every chosen cell was shorter than {MIN_CELL_CHARS} characters")
    used = db.scalar(select(func.coalesce(func.sum(EdmDataset.cell_count), 0)).where(EdmDataset.tenant_id == tenant_id)) or 0
    if int(used) + len(cells) > MAX_CELLS_PER_TENANT:
        raise EdmError(f"at most {MAX_CELLS_PER_TENANT:,} cells across a tenant's datasets; delete a dataset or choose fewer columns", 413)

    dataset = EdmDataset(
        id=dataset_id, tenant_id=tenant_id, name=name, category=category, columns=names, min_fields=min_fields,
        row_count=kept_rows, cell_count=len(cells), skipped_cells=skipped, enabled=True, created_at=utcnow(), created_by=by or "",
    )
    db.add(dataset)
    db.flush()
    for start in range(0, len(cells), _INSERT_CHUNK):
        db.execute(insert(EdmFingerprint), cells[start : start + _INSERT_CHUNK])
    db.flush()
    profile_module.invalidate(tenant_id)
    return _view(dataset)


def delete_dataset(db: Session, tenant_id: str, dataset_id: str) -> dict[str, Any] | None:
    from app.db.models.detection import EdmDataset, EdmFingerprint
    from app.services.detection import profile as profile_module

    dataset = db.get(EdmDataset, str(dataset_id))
    if dataset is None or dataset.tenant_id != tenant_id:
        return None
    view = _view(dataset)
    db.execute(delete(EdmFingerprint).where(EdmFingerprint.dataset_id == dataset.id, EdmFingerprint.tenant_id == tenant_id))
    db.delete(dataset)
    db.flush()
    drop_index(tenant_id)
    profile_module.invalidate(tenant_id)
    return view


# ---- Matching --------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class IndexedDataset:
    id: str
    name: str
    category: str
    columns: tuple[str, ...]
    min_fields: int


@dataclass(frozen=True)
class EdmIndex:
    key: bytes
    datasets: tuple[IndexedDataset, ...]
    #: The first 64 bits of a cell digest -> packed (dataset index << 32 | row << 4 | column), or a list of them.
    table: dict[int, Any]

    @property
    def size(self) -> int:
        return len(self.table)


def _pack(dataset_index: int, row: int, column: int) -> int:
    return (dataset_index << 32) | (row << 4) | column


def _unpack(packed: int) -> tuple[int, int, int]:
    return packed >> 32, (packed >> 4) & 0x0FFFFFFF, packed & 0xF


_INDEX_LOCK = threading.Lock()
_INDEXES: dict[str, tuple[tuple[Any, ...], EdmIndex]] = {}


def drop_index(tenant_id: str | None = None) -> None:
    with _INDEX_LOCK:
        if tenant_id is None:
            _INDEXES.clear()
        else:
            _INDEXES.pop(str(tenant_id), None)


def load_index(db: Session, tenant_id: str, salt: str) -> EdmIndex | None:
    """The tenant's enabled datasets as an in-memory index (rebuilt only when the datasets or the salt change)."""
    from app.db.models.detection import EdmDataset, EdmFingerprint

    datasets = db.scalars(
        select(EdmDataset).where(EdmDataset.tenant_id == tenant_id, EdmDataset.enabled.is_(True)).order_by(EdmDataset.created_at, EdmDataset.id)
    ).all()
    if not datasets or not salt:
        drop_index(tenant_id)
        return None
    signature = (salt, tuple((d.id, int(d.min_fields)) for d in datasets))
    with _INDEX_LOCK:
        cached = _INDEXES.get(tenant_id)
    if cached and cached[0] == signature:
        return cached[1]
    position = {d.id: i for i, d in enumerate(datasets)}
    table: dict[int, Any] = {}
    rows = db.execute(
        select(EdmFingerprint.dataset_id, EdmFingerprint.row_index, EdmFingerprint.column_index, EdmFingerprint.digest).where(
            EdmFingerprint.tenant_id == tenant_id, EdmFingerprint.dataset_id.in_(list(position))
        )
    )
    for dataset_id, row_index, column_index, digest_hex in rows:
        packed = _pack(position[dataset_id], int(row_index), int(column_index))
        slot = int(str(digest_hex)[:16], 16)
        current = table.get(slot)
        if current is None:
            table[slot] = packed
        elif isinstance(current, list):
            current.append(packed)
        else:
            table[slot] = [current, packed]
    index = EdmIndex(
        key=tenant_key(salt),
        datasets=tuple(IndexedDataset(d.id, d.name, d.category, tuple(d.columns or []), int(d.min_fields)) for d in datasets),
        table=table,
    )
    with _INDEX_LOCK:
        _INDEXES[tenant_id] = (signature, index)
    return index


def match(candidates: Iterable[str], index: EdmIndex | None) -> list[dict[str, Any]]:
    """Datasets with at least one record matched (min_fields of its columns found among the candidates): ids, names,
    the number of records and the column names matched; never a value."""
    if index is None or not index.table:
        return []
    found: dict[tuple[int, int], set[int]] = {}
    for value in {candidate.lstrip("+") for candidate in candidates}:
        if len(value) < MIN_CELL_CHARS:
            continue
        slot = int(cell_digest(index.key, value)[:16], 16)
        entry = index.table.get(slot)
        if entry is None:
            continue
        for packed in entry if isinstance(entry, list) else (entry,):
            dataset_index, row, column = _unpack(packed)
            found.setdefault((dataset_index, row), set()).add(column)
    hits: list[dict[str, Any]] = []
    for dataset_index, dataset in enumerate(index.datasets):
        records = [cols for (d, _row), cols in found.items() if d == dataset_index and len(cols) >= dataset.min_fields]
        if not records:
            continue
        fields = sorted({dataset.columns[c] for cols in records for c in cols if c < len(dataset.columns)})
        hits.append(
            {
                "set_id": dataset.id,
                "name": dataset.name,
                "category": dataset.category,
                "matches": len(records),
                "kind": "records",
                "fields": fields,
                "min_fields": dataset.min_fields,
            }
        )
    return hits
