"""Which devices Microsoft Defender for Endpoint sees that Hawk AI does not protect yet (HK-00.03.72).

Defender's device list (pulled by the Defender connector as items of type "device": computerDnsName, osPlatform,
lastSeen, healthStatus, onboardingStatus, aadDeviceId) joined with Hawk AI's own devices (deployment_endpoints: every
enrolled browser extension and endpoint agent):

- matched by the Microsoft Entra device id when both sides have it (Defender's aadDeviceId, Hawk AI's
  entra_device_id fact), otherwise by host name: lower case, the first DNS label ("LAPTOP-7.contoso.com" and
  "laptop-7" are the same machine; Windows and macOS report one or the other);
- only active Defender devices count: seen in the last 30 days, Windows or macOS, not "Inactive", and onboarded when
  Defender says so; servers can be left out;
- a Hawk AI device counts when it is not revoked and was seen in the last 30 days.
"""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.activity_audit import DeploymentEndpoint
from app.db.models.monitoring import Connector, ConnectorItem

ACTIVE_WITHIN_DAYS = 30
PLATFORMS = ("windows", "macos")
CSV_COLUMNS = ("Device", "Platform", "OS version", "Last seen in Defender", "Health", "Onboarding", "Entra device id", "Defender device id", "Device group", "Server")
_GUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _parse(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return _aware(value)
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return _aware(datetime.fromisoformat(text.replace("Z", "+00:00")))
    except ValueError:
        return None


def normalize_hostname(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if not text:
        return ""
    if "\\" in text:  # DOMAIN\HOST
        text = text.rsplit("\\", 1)[-1]
    first = text.split(".", 1)[0]
    return re.sub(r"[^a-z0-9-]", "", first)[:63]


def normalize_entra_id(value: Any) -> str:
    text = str(value or "").strip().strip("{}").lower()
    return text if _GUID_RE.match(text) and text != "00000000-0000-0000-0000-000000000000" else ""


def platform_of(os_platform: Any) -> str:
    text = str(os_platform or "").lower()
    if text.startswith("windows") or "windowsserver" in text:
        return "windows"
    if text.startswith("mac") or text == "osx":
        return "macos"
    if text.startswith("linux") or text in {"ubuntu", "redhatenterpriselinux", "centos", "debian", "suse", "oraclelinux"}:
        return "linux"
    if text in {"ios", "android"}:
        return text
    return text or "unknown"


def is_server(os_platform: Any) -> bool:
    return "server" in str(os_platform or "").lower()


def _defender_devices(db: Session, connector: Connector) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(ConnectorItem).where(
            ConnectorItem.tenant_id == connector.tenant_id,
            ConnectorItem.connector_id == connector.id,
            ConnectorItem.item_type == "device",
        )
    ).all()
    out = []
    for row in rows:
        details = dict(row.details or {})
        os_platform = details.get("osPlatform") or row.category or ""
        out.append(
            {
                "defender_id": str(details.get("id") or row.external_id or ""),
                "name": str(details.get("computerDnsName") or row.title or ""),
                "os_platform": str(os_platform),
                "platform": platform_of(os_platform),
                "os_version": str(details.get("osVersion") or ""),
                "last_seen": _parse(details.get("lastSeen")) or _aware(row.observed_at),
                "health": str(details.get("healthStatus") or row.status or ""),
                "onboarding": str(details.get("onboardingStatus") or ""),
                "entra_device_id": normalize_entra_id(details.get("aadDeviceId")),
                "device_group": str(details.get("rbacGroupName") or ""),
                "server": is_server(os_platform),
            }
        )
    return out


def _hawk_devices(db: Session, tenant_id: str, *, now: datetime) -> tuple[set[str], set[str], int]:
    since = now - timedelta(days=ACTIVE_WITHIN_DAYS)
    rows = db.scalars(select(DeploymentEndpoint).where(DeploymentEndpoint.tenant_id == tenant_id)).all()
    ids: set[str] = set()
    names: set[str] = set()
    count = 0
    for row in rows:
        if row.status == "revoked":
            continue
        seen = _aware(row.last_seen_at)
        if seen is None or seen < since:
            continue
        count += 1
        entra = normalize_entra_id((row.metadata_json or {}).get("entra_device_id"))
        if entra:
            ids.add(entra)
        name = normalize_hostname(row.hostname)
        if name:
            names.add(name)
    return ids, names, count


def _active(device: dict[str, Any], *, now: datetime, include_servers: bool) -> bool:
    seen = device["last_seen"]
    if seen is None or seen < now - timedelta(days=ACTIVE_WITHIN_DAYS):
        return False
    if device["platform"] not in PLATFORMS:
        return False
    if device["health"].lower() == "inactive":
        return False
    if device["onboarding"] and device["onboarding"].lower() not in {"onboarded"}:
        return False
    if device["server"] and not include_servers:
        return False
    return True


def coverage(
    db: Session,
    *,
    connector: Connector,
    include_servers: bool = False,
    platform: str | None = None,
    search: str | None = None,
    now: datetime | None = None,
    limit: int = 500,
) -> dict[str, Any]:
    """"N of M active Defender devices have Hawk AI", and the devices without it (filtered for the list)."""

    now = now or datetime.now(timezone.utc)
    devices = _defender_devices(db, connector)
    hawk_ids, hawk_names, hawk_count = _hawk_devices(db, connector.tenant_id, now=now)
    active = [d for d in devices if _active(d, now=now, include_servers=include_servers)]
    covered: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    for device in active:
        by_id = bool(device["entra_device_id"]) and device["entra_device_id"] in hawk_ids
        by_name = normalize_hostname(device["name"]) in hawk_names if device["name"] else False
        device["matched_by"] = "entra_device_id" if by_id else ("hostname" if by_name else "")
        (covered if device["matched_by"] else missing).append(device)
    total = len(active)
    percent = round(100.0 * len(covered) / total, 1) if total else None
    by_platform = {
        name: {"active": sum(1 for d in active if d["platform"] == name), "covered": sum(1 for d in covered if d["platform"] == name)}
        for name in PLATFORMS
    }

    wanted_platform = (platform or "").strip().lower()
    needle = (search or "").strip().lower()
    listed = [
        d
        for d in missing
        if (not wanted_platform or d["platform"] == wanted_platform) and (not needle or needle in d["name"].lower() or needle in d["device_group"].lower())
    ]
    listed.sort(key=lambda d: (d["last_seen"] or now), reverse=True)
    summary = (
        f"{len(covered)} of {total} active Defender devices have Hawk AI ({percent:g}%)."
        if total
        else "No active Windows or macOS devices in Defender yet: pull the connector with Machine.Read.All granted."
    )
    return {
        "summary": summary,
        "active": total,
        "covered": len(covered),
        "missing": len(missing),
        "percent": percent,
        "by_platform": by_platform,
        "matched_by": {
            "entra_device_id": sum(1 for d in covered if d["matched_by"] == "entra_device_id"),
            "hostname": sum(1 for d in covered if d["matched_by"] == "hostname"),
        },
        "defender_devices": len(devices),
        "hawk_devices": hawk_count,
        "active_within_days": ACTIVE_WITHIN_DAYS,
        "include_servers": include_servers,
        "filters": {"platform": wanted_platform or None, "search": needle or None},
        "devices": [_public(d) for d in listed[:limit]],
        "listed": len(listed),
        "truncated": len(listed) > limit,
    }


def _public(device: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": device["name"],
        "platform": device["platform"],
        "os_platform": device["os_platform"],
        "os_version": device["os_version"],
        "last_seen": device["last_seen"].isoformat() if device["last_seen"] else None,
        "health": device["health"],
        "onboarding": device["onboarding"],
        "entra_device_id": device["entra_device_id"] or None,
        "defender_id": device["defender_id"],
        "device_group": device["device_group"],
        "server": device["server"],
    }


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def coverage_csv(result: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    for d in result["devices"]:
        writer.writerow(
            [
                _csv_safe(v)
                for v in (
                    d["name"], d["os_platform"], d["os_version"], d["last_seen"], d["health"], d["onboarding"],
                    d["entra_device_id"] or "", d["defender_id"], d["device_group"], "yes" if d["server"] else "no",
                )
            ]
        )
    return buffer.getvalue()


def coverage_for_tenant(db: Session, *, tenant_id: str, include_servers: bool = False) -> dict[str, Any] | None:
    """The coverage of the tenant's first Defender connector with devices, for the rollout page; None without one."""

    connectors = db.scalars(
        select(Connector).where(Connector.tenant_id == tenant_id, Connector.provider_key == "microsoft_defender")
    ).all()
    for connector in connectors:
        result = coverage(db, connector=connector, include_servers=include_servers, limit=0)
        if result["defender_devices"]:
            return {**result, "connector_id": connector.id, "connector_name": connector.name}
    return None
