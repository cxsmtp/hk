"""What connectors fetched (connector_items): stored by each pull, listed under the connector on Integrations.

A pull (app/services/monitoring_service.py run_connector_once) hands over one row per vendor record: a Checkmarx One
finding, project or scan; a Microsoft Defender alert or incident; an Entra sign-in… Rows are keyed by connector, type
and the vendor's own id, so the same record pulled again is updated (last seen), not repeated. The details kept are
the metadata the connector's provider allows (Microsoft Graph records stay metadata-only), never credentials.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.monitoring import Connector, ConnectorItem

#: Where people look for what a provider's records are, shown as the card's link (the console's own pages).
ITEM_LABELS: dict[str, str] = {
    "finding": "findings",
    "project": "projects",
    "scan": "scans",
    "alerts": "alerts",
    "incidents": "incidents",
    # Microsoft Defender for Endpoint (app/services/defender_endpoint_service.py).
    "device": "devices",
    "ai_app": "AI apps on endpoints",
    "vulnerability": "vulnerabilities in AI apps",
    "endpoint_alert": "endpoint alerts",
    "ai_traffic": "AI domains reached from endpoints",
}

_MAX_DETAILS_BYTES = 8000


def _clean(value: Any, limit: int) -> str:
    return str(value or "").strip()[:limit]


def _external_id(value: Any) -> str:
    text = str(value or "").strip()
    if len(text) <= 255:
        return text
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _bounded(details: Any) -> dict[str, Any]:
    import json

    if not isinstance(details, dict):
        return {}
    try:
        encoded = json.dumps(details, default=str)
    except (TypeError, ValueError):
        return {}
    if len(encoded) <= _MAX_DETAILS_BYTES:
        return json.loads(encoded)
    kept: dict[str, Any] = {}
    for key, value in details.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            kept[str(key)] = value[:300] if isinstance(value, str) else value
    kept["details_truncated"] = True
    return kept


def store_items(db: Session, *, connector: Connector, items: list[dict[str, Any]], seen_at: datetime | None = None) -> dict[str, int]:
    """Insert or update the rows of one pull; returns the count per item type."""

    now = seen_at or datetime.now(timezone.utc)
    provider_key = connector.provider_key or connector.connector_type
    counts: dict[str, int] = {}
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for item in items:
        item_type = _clean(item.get("item_type"), 64) or "record"
        external_id = _external_id(item.get("external_id"))
        if not external_id:
            continue
        unique[(item_type, external_id)] = item
    if not unique:
        return counts
    existing: dict[tuple[str, str], ConnectorItem] = {}
    keys = list(unique.keys())
    for start in range(0, len(keys), 500):
        chunk_ids = [external_id for _, external_id in keys[start : start + 500]]
        for row in db.scalars(
            select(ConnectorItem).where(ConnectorItem.connector_id == connector.id, ConnectorItem.external_id.in_(chunk_ids))
        ).all():
            existing[(row.item_type, row.external_id)] = row
    for (item_type, external_id), item in unique.items():
        row = existing.get((item_type, external_id))
        if row is None:
            row = ConnectorItem(
                tenant_id=connector.tenant_id,
                connector_id=connector.id,
                provider_key=provider_key,
                item_type=item_type,
                external_id=external_id,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(row)
        row.title = _clean(item.get("title"), 500)
        row.severity = _clean(item.get("severity"), 32).lower()
        row.status = _clean(item.get("status"), 64)
        row.category = _clean(item.get("category"), 128)
        url = _clean(item.get("url"), 1024)
        row.url = url if url.lower().startswith("https://") else ""
        row.observed_at = _clean(item.get("observed_at"), 64)
        row.details = _bounded(item.get("details"))
        row.last_seen_at = now
        counts[item_type] = counts.get(item_type, 0) + 1
    db.flush()
    return counts


def list_items(
    db: Session,
    *,
    tenant_id: str,
    connector_id: str,
    item_type: str | None = None,
    severity: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    query = select(ConnectorItem).where(ConnectorItem.tenant_id == tenant_id, ConnectorItem.connector_id == connector_id)
    if item_type:
        query = query.where(ConnectorItem.item_type == item_type)
    if severity:
        query = query.where(ConnectorItem.severity == severity.lower())
    total = int(db.scalar(select(func.count()).select_from(query.subquery())) or 0)
    rows = db.scalars(query.order_by(ConnectorItem.last_seen_at.desc(), ConnectorItem.title).limit(limit).offset(offset)).all()
    type_counts = {
        str(kind): int(count)
        for kind, count in db.execute(
            select(ConnectorItem.item_type, func.count())
            .where(ConnectorItem.tenant_id == tenant_id, ConnectorItem.connector_id == connector_id)
            .group_by(ConnectorItem.item_type)
        ).all()
    }
    return {
        "items": [
            {
                "id": row.id,
                "item_type": row.item_type,
                "external_id": row.external_id,
                "title": row.title,
                "severity": row.severity,
                "status": row.status,
                "category": row.category,
                "url": row.url,
                "observed_at": row.observed_at,
                "details": row.details or {},
                "first_seen_at": row.first_seen_at,
                "last_seen_at": row.last_seen_at,
            }
            for row in rows
        ],
        "total": total,
        "type_counts": type_counts,
        "limit": limit,
        "offset": offset,
    }


def summary_text(*, status: str, counts: dict[str, int], warnings: list[str], error: str | None) -> str:
    """The card's one line: what the last pull did, in plain words."""

    fetched = sum(counts.values())
    parts = ", ".join(f"{count} {ITEM_LABELS.get(kind, kind.replace('_', ' '))}" for kind, count in sorted(counts.items()))
    if status == "error":
        return f"Last pull failed: {error}" if error else "Last pull failed."
    if status == "stub":
        return "This provider has no live pull."
    head = f"Fetched {fetched} item{'s' if fetched != 1 else ''}" + (f" ({parts})" if parts else "") + "."
    if fetched == 0:
        head = "Connected, but the provider returned nothing to fetch."
    if warnings:
        return f"{head} Some reads failed: {' '.join(warnings)}"
    return head
