"""CrowdStrike Falcon at parity with Microsoft Defender (HK-00.03.76).

- Cloud: the connector's Falcon cloud, one of CROWDSTRIKE_CLOUDS (us-1 api.crowdstrike.com, us-2
  api.us-2.crowdstrike.com, eu-1 api.eu-1.crowdstrike.com, us-gov-1 api.laggar.gcw.crowdstrike.com, us-gov-2
  api.us-gov-2.crowdstrike.mil). This module only ever calls those fixed hosts (a base_url saved on the connector is
  not used here), through connector_http and the egress policy of the CrowdStrike connector.
- Alerts: the connector's pull reads Alerts API v2 incrementally (created_timestamp cursor, the composite ids, then the
  records) and, since this release, keeps the alerts about AI as their own signal ("ai_risk_signal"), like Defender's.
- Coverage: which active Falcon hosts (Windows and macOS workstations seen in the last 30 days) Hawk AI protects,
  matched by host name with Hawk AI's own devices, like defender_coverage_service.
- Custom IOCs: opt in ("Send Hawk AI blocks to CrowdStrike"). Hawk AI's decisions (blocked apps; AI apps not approved)
  become domain IOCs (POST /iocs/entities/indicators/v1; scope "IOC Management: Write"), each one in a ledger
  (connector_push_items, kind "crowdstrike_ioc"); Hawk AI only changes or removes its own: a changed or renewed IOC
  is updated in place by its id (PATCH /iocs/entities/indicators/v1), so there is never a moment without it, and one
  is removed (DELETE /iocs/entities/indicators/v1?ids=...) only from the ledger once CrowdStrike confirms that id.
  An answer with "errors" is never read as a success. The first sync, any that changes more than the preview
  threshold, and any that adds an AI app found only by discovery wait for an administrator's approval of the previewed
  plan. Syncs of one connector run one at a time. Expiring IOCs are renewed half way.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.connector_push import ConnectorPushItem
from app.db.models.monitoring import Connector, ConnectorItem

logger = logging.getLogger(__name__)

PROVIDER_KEY = "crowdstrike"
DESTINATION_SOURCE = "monitoring:crowdstrike"
KIND = "crowdstrike_ioc"
BATCH_SIZE = 200
DEFAULT_EXPIRY_DAYS = 30
DEFAULT_PREVIEW_THRESHOLD = 25
RENEW_FRACTION = 0.5
PREVIEW_SAMPLE = 200
IOC_SCOPE = "IOC Management: Read and Write"
#: Hawk AI's action -> the IOC's severity. Domain IOCs are sent with action "detect" unless block_action is "prevent".
SEVERITY = {"Block": "high", "Warn": "medium", "Audit": "informational"}


class CrowdStrikeError(Exception):
    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


# ── Cloud and client ─────────────────────────────────────────────────────────────────────────────────────────────


def cloud_key(connector_config: dict[str, Any] | None) -> str:
    from app.services.integration_connector_service import CROWDSTRIKE_CLOUDS

    key = str((connector_config or {}).get("cloud") or "us-1").strip().lower()
    if key not in CROWDSTRIKE_CLOUDS:
        raise CrowdStrikeError(f"Unknown Falcon cloud: choose one of {', '.join(CROWDSTRIKE_CLOUDS)}.")
    return key


def base_url_for(connector_config: dict[str, Any] | None) -> str:
    from app.services.integration_connector_service import CROWDSTRIKE_CLOUDS

    return CROWDSTRIKE_CLOUDS[cloud_key(connector_config)][1]


class FalconClient:
    """OAuth2 client credentials at the connector's Falcon cloud; JSON requests through connector_http."""

    def __init__(self, *, base_url: str, client_id: str, client_secret: str, destination_policy: Any, http: Any = None) -> None:
        from app.services.connector_http import ConnectorHttp

        self.base_url = base_url.rstrip("/")
        self.client_id = client_id
        self._secret = client_secret
        self.http = http or ConnectorHttp(policy=destination_policy, source=DESTINATION_SOURCE)
        self._token: str | None = None

    def close(self) -> None:
        try:
            self.http.close()
        except Exception:  # noqa: BLE001
            pass

    def token(self) -> str:
        if self._token:
            return self._token
        response = self.http.request(
            "POST",
            f"{self.base_url}/oauth2/token",
            data={"client_id": self.client_id, "client_secret": self._secret},
            headers={"Accept": "application/json"},
            timeout=20.0,
        )
        if int(response.status_code) >= 400:
            raise CrowdStrikeError(
                f"CrowdStrike sign-in was refused ({response.status_code}): check the API client's ID and secret and the Falcon cloud.",
                status=int(response.status_code),
            )
        try:
            token = str((response.json() or {}).get("access_token") or "").strip()
        except Exception:  # noqa: BLE001
            token = ""
        if not token:
            raise CrowdStrikeError("CrowdStrike sign-in returned no access token.")
        self._token = token
        return token

    def request(self, method: str, path: str, *, json_body: Any = None, what: str) -> dict[str, Any]:
        """The answer's body. Refused (an error) when CrowdStrike answers 4xx/5xx with nothing done; an answer that
        did part of it keeps its "errors" for the caller, which never reads them as success."""

        kwargs: dict[str, Any] = {"headers": {"Authorization": f"Bearer {self.token()}", "Accept": "application/json"}, "timeout": 60.0}
        if json_body is not None:
            kwargs["json"] = json_body
        response = self.http.request(method, f"{self.base_url}{path}", **kwargs)
        status = int(response.status_code)
        try:
            body = response.json()
        except Exception:  # noqa: BLE001
            body = {}
        body = body if isinstance(body, dict) else {}
        if status == 403:
            raise CrowdStrikeError(f"{what}: the API client lacks the scope {IOC_SCOPE} (Falcon console → Support and resources → API clients and keys).", status=status)
        errors = [e for e in (body.get("errors") or []) if isinstance(e, dict)]
        if status >= 400 and not body.get("resources"):
            said = "; ".join(str(e.get("message") or "")[:200] for e in errors)
            raise CrowdStrikeError(f"{what}: CrowdStrike answered {status}" + (f" ({said})" if said else "") + ".", status=status)
        body["errors"] = errors
        return body


def _error_text(errors: list[dict[str, Any]]) -> str:
    return "; ".join(str(e.get("message") or "")[:200] for e in errors if str(e.get("message") or "").strip())[:500]


def client_from_connector(connector: Connector, secrets: dict[str, Any], *, destination_policy: Any) -> FalconClient:
    client_id = str(secrets.get("client_id") or "").strip()
    client_secret = str(secrets.get("client_secret") or "").strip()
    if not client_id or not client_secret:
        raise CrowdStrikeError("Missing CrowdStrike client credentials (the API client's ID and secret).")
    base = base_url_for(connector.config)
    destination_policy.validate(base, source=DESTINATION_SOURCE)
    return FalconClient(base_url=base, client_id=client_id, client_secret=client_secret, destination_policy=destination_policy)


# ── Coverage ─────────────────────────────────────────────────────────────────────────────────────────────────────


def _falcon_hosts(db: Session, connector: Connector) -> list[dict[str, Any]]:
    from app.services.defender_coverage_service import _parse, normalize_hostname, platform_of

    rows = db.scalars(
        select(ConnectorItem).where(
            ConnectorItem.tenant_id == connector.tenant_id, ConnectorItem.connector_id == connector.id, ConnectorItem.item_type == "hosts"
        )
    ).all()
    out = []
    for row in rows:
        d = dict(row.details or {})
        product = str(d.get("product_type_desc") or "")
        out.append(
            {
                "falcon_id": str(d.get("device_id") or row.external_id or ""),
                "name": str(d.get("hostname") or row.title or ""),
                "key": normalize_hostname(d.get("hostname") or row.title),
                "platform": platform_of(d.get("platform_name") or ""),
                "os_version": str(d.get("os_version") or ""),
                "last_seen": _parse(d.get("last_seen")) or _aware(row.observed_at),
                "status": str(d.get("status") or ""),
                "server": product.lower() in {"server", "domain controller"},
            }
        )
    return out


def coverage(db: Session, *, connector: Connector, include_servers: bool = False, search: str | None = None, now: datetime | None = None, limit: int = 500) -> dict[str, Any]:
    """"N of M active Falcon hosts have Hawk AI", and the active Windows and macOS hosts without it."""

    from app.services.defender_coverage_service import ACTIVE_WITHIN_DAYS, PLATFORMS, _hawk_devices

    now = now or _now()
    hosts = _falcon_hosts(db, connector)
    _ids, hawk_names, hawk_count = _hawk_devices(db, connector.tenant_id, now=now)
    since = now - timedelta(days=ACTIVE_WITHIN_DAYS)
    active = [
        h for h in hosts
        if h["last_seen"] is not None and h["last_seen"] >= since and h["platform"] in PLATFORMS and (include_servers or not h["server"])
    ]
    covered = [h for h in active if h["key"] and h["key"] in hawk_names]
    missing = [h for h in active if not (h["key"] and h["key"] in hawk_names)]
    needle = (search or "").strip().lower()
    listed = sorted([h for h in missing if not needle or needle in h["name"].lower()], key=lambda h: h["last_seen"] or now, reverse=True)
    total = len(active)
    percent = round(100.0 * len(covered) / total, 1) if total else None
    return {
        "summary": (
            f"{len(covered)} of {total} active Falcon hosts have Hawk AI ({percent:g}%)."
            if total
            else "No active Windows or macOS hosts from CrowdStrike yet: pull the connector with Hosts: Read granted."
        ),
        "active": total,
        "covered": len(covered),
        "missing": len(missing),
        "percent": percent,
        "by_platform": {p: {"active": sum(1 for h in active if h["platform"] == p), "covered": sum(1 for h in covered if h["platform"] == p)} for p in PLATFORMS},
        "falcon_hosts": len(hosts),
        "hawk_devices": hawk_count,
        "active_within_days": ACTIVE_WITHIN_DAYS,
        "include_servers": include_servers,
        "hosts": [
            {
                "name": h["name"], "platform": h["platform"], "os_version": h["os_version"],
                "last_seen": h["last_seen"].isoformat() if h["last_seen"] else None, "status": h["status"],
                "falcon_id": h["falcon_id"], "server": h["server"],
            }
            for h in listed[:limit]
        ],
        "listed": len(listed),
        "truncated": len(listed) > limit,
    }


# ── IOC settings ─────────────────────────────────────────────────────────────────────────────────────────────────


def ioc_settings(connector_config: dict[str, Any] | None) -> dict[str, Any]:
    raw = (connector_config or {}).get("crowdstrike_iocs")
    raw = raw if isinstance(raw, dict) else {}

    def flag(key: str, default: bool) -> bool:
        value = raw.get(key, default)
        return value if isinstance(value, bool) else str(value).strip().lower() in {"1", "true", "yes", "on"}

    def number(key: str, default: int, low: int, high: int) -> int:
        try:
            return max(low, min(high, int(raw.get(key, default))))
        except (TypeError, ValueError):
            return default

    block_action = str(raw.get("block_action") or "detect")
    return {
        "enabled": flag("enabled", False),
        "block": flag("block", True),
        "warn": flag("warn", True),
        "audit": False,
        "block_action": block_action if block_action in {"detect", "prevent"} else "detect",
        "expiry_days": number("expiry_days", DEFAULT_EXPIRY_DAYS, 1, 365),
        "preview_threshold": number("preview_threshold", DEFAULT_PREVIEW_THRESHOLD, 0, 10_000),
    }


def clean_ioc_settings(payload: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    merged = ioc_settings({"crowdstrike_iocs": current or {}})
    unknown = set(payload) - {"enabled", "block", "warn", "block_action", "expiry_days", "preview_threshold"}
    if unknown:
        raise ValueError(f"Unknown setting: {', '.join(sorted(unknown))}")
    for key in ("enabled", "block", "warn"):
        if payload.get(key) is not None:
            if not isinstance(payload[key], bool):
                raise ValueError(f"{key} must be true or false")
            merged[key] = payload[key]
    if payload.get("block_action") is not None:
        if payload["block_action"] not in {"detect", "prevent"}:
            raise ValueError("block_action must be detect or prevent")
        merged["block_action"] = payload["block_action"]
    for key, low, high in (("expiry_days", 1, 365), ("preview_threshold", 0, 10_000)):
        if payload.get(key) is not None:
            try:
                value = int(payload[key])
            except (TypeError, ValueError):
                raise ValueError(f"{key} must be a whole number") from None
            if not low <= value <= high:
                raise ValueError(f"{key} must be between {low} and {high}")
            merged[key] = value
    merged.pop("audit", None)
    return merged


# ── The plan ─────────────────────────────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Wanted:
    domain: str
    hawk_action: str
    ioc_action: str
    app_key: str
    app_label: str
    reason: str


@dataclass
class Plan:
    add: list[Wanted] = field(default_factory=list)
    change: list[tuple[ConnectorPushItem, Wanted]] = field(default_factory=list)
    renew: list[tuple[ConnectorPushItem, Wanted]] = field(default_factory=list)
    remove: list[ConnectorPushItem] = field(default_factory=list)
    keep: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def changes(self) -> int:
        return len(self.add) + len(self.change) + len(self.remove)

    def fingerprint(self) -> str:
        rows = sorted(
            [("add", w.domain, w.ioc_action) for w in self.add]
            + [("change", w.domain, w.ioc_action) for _, w in self.change]
            + [("remove", r.item_value, r.action) for r in self.remove]
        )
        return hashlib.sha256(json.dumps(rows).encode()).hexdigest()[:32]

    def counts(self) -> dict[str, int]:
        return {"add": len(self.add), "change": len(self.change), "remove": len(self.remove), "renew": len(self.renew), "unchanged": self.keep}


def desired_iocs(db: Session, *, connector: Connector, settings: dict[str, Any]) -> tuple[list[Wanted], list[str]]:
    """Hawk AI's decisions as domain IOCs (the decisions Defender gets as indicators; URL paths are left out)."""

    from app.services.defender_indicator_service import desired_indicators

    desired, notes = desired_indicators(db, tenant_id=connector.tenant_id, settings=settings)
    out: dict[str, Wanted] = {}
    for d in desired:
        if d.indicator_type != "DomainName":
            continue
        ioc_action = settings["block_action"] if d.action == "Block" else "detect"
        out.setdefault(d.value, Wanted(d.value, d.action, ioc_action, d.app_key, d.app_label, d.reason))
    return sorted(out.values(), key=lambda w: (w.hawk_action != "Block", w.domain)), notes


def _ledger(db: Session, connector: Connector) -> list[ConnectorPushItem]:
    return list(
        db.scalars(
            select(ConnectorPushItem).where(
                ConnectorPushItem.tenant_id == connector.tenant_id, ConnectorPushItem.connector_id == connector.id, ConnectorPushItem.kind == KIND
            )
        ).all()
    )


def compute_plan(wanted: list[Wanted], ledger: list[ConnectorPushItem], *, now: datetime, expiry_days: int) -> Plan:
    plan = Plan()
    by_value = {row.item_value: row for row in ledger}
    renew_before = now + timedelta(days=expiry_days * RENEW_FRACTION)
    keys = {w.domain for w in wanted}
    for w in wanted:
        row = by_value.get(w.domain)
        if row is None:
            plan.add.append(w)
        elif row.action != w.ioc_action or row.state != "active" or not row.external_id:
            plan.change.append((row, w))
        elif (_aware(row.expires_at) or now) <= renew_before:
            plan.renew.append((row, w))
        else:
            plan.keep += 1
    plan.remove = [row for value, row in by_value.items() if value not in keys]
    return plan


def _plan_for(db: Session, connector: Connector, *, now: datetime) -> tuple[Plan, dict[str, Any]]:
    settings = ioc_settings(connector.config)
    wanted, notes = desired_iocs(db, connector=connector, settings=settings)
    plan = compute_plan(wanted, _ledger(db, connector), now=now, expiry_days=settings["expiry_days"])
    plan.notes = notes
    return plan, settings


def _needs_approval(connector: Connector, plan: Plan, settings: dict[str, Any]) -> bool:
    first = not ((connector.metadata_json or {}).get("crowdstrike_ioc_sync") or {}).get("synced_once")
    # An AI app found only by discovery (not decided by an administrator) is never pushed without one seeing it.
    discovered = any(w.reason == "unapproved_ai" for w in plan.add) or any(w.reason == "unapproved_ai" and row.action != w.ioc_action for row, w in plan.change)
    return first or discovered or plan.changes > settings["preview_threshold"]


def _public(w: Wanted) -> dict[str, Any]:
    from app.services.defender_indicator_service import REASONS

    return {"value": w.domain, "action": w.ioc_action, "hawk_action": w.hawk_action, "app": w.app_label, "reason": REASONS.get(w.reason, w.reason)}


def preview(db: Session, *, connector: Connector, now: datetime | None = None) -> dict[str, Any]:
    """What a sync would add, change and remove in CrowdStrike now. Sends nothing."""

    now = now or _now()
    plan, settings = _plan_for(db, connector, now=now)
    body = {
        "computed_at": now.isoformat(),
        "plan_hash": plan.fingerprint(),
        "counts": plan.counts(),
        "add": [_public(w) for w in plan.add[:PREVIEW_SAMPLE]],
        "change": [{**_public(w), "from": row.action} for row, w in plan.change[:PREVIEW_SAMPLE]],
        "remove": [{"value": r.item_value, "action": r.action, "app": r.app_label} for r in plan.remove[:PREVIEW_SAMPLE]],
        "notes": plan.notes,
        "needs_approval": _needs_approval(connector, plan, settings),
        "threshold": settings["preview_threshold"],
        "enabled": settings["enabled"],
    }
    meta = dict(connector.metadata_json or {})
    meta["crowdstrike_ioc_preview"] = {k: body[k] for k in ("computed_at", "plan_hash", "counts", "needs_approval")}
    connector.metadata_json = meta
    return body


# ── Sending ──────────────────────────────────────────────────────────────────────────────────────────────────────


def _ioc(w: Wanted, expires: datetime) -> dict[str, Any]:
    from app.services.defender_indicator_service import REASONS

    return {
        "type": "domain",
        "value": w.domain,
        "action": w.ioc_action,
        "severity": SEVERITY.get(w.hawk_action, "medium"),
        "platforms": ["windows", "mac", "linux"],
        "applied_globally": True,
        "source": "Hawk AI",
        "description": f"Hawk AI: {w.app_label}. {REASONS.get(w.reason, w.reason)}. Change the decision in Hawk AI, not here."[:500],
        "expiration": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _create(client: FalconClient, items: list[Wanted], expires: datetime) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for start in range(0, len(items), BATCH_SIZE):
        batch = items[start : start + BATCH_SIZE]
        body = client.request("POST", "/iocs/entities/indicators/v1", json_body={"comment": "Hawk AI decisions", "indicators": [_ioc(w, expires) for w in batch]}, what="Custom IOCs")
        wanted = {w.domain for w in batch}
        for row in body.get("resources") or []:
            if not isinstance(row, dict):
                continue
            value = str(row.get("value") or "").strip().lower()
            if value not in wanted:
                continue
            ioc_id = str(row.get("id") or "").strip()
            said = str(row.get("message") or "")[:500]
            failed = not ioc_id or bool(said and row.get("message_type") == "error")
            results[value] = {"id": None if failed else ioc_id, "failed": failed, "reason": said}
        said = _error_text(body.get("errors") or [])
        for w in batch:
            results.setdefault(w.domain, {"id": None, "failed": True, "reason": said or "CrowdStrike did not accept this IOC; the next sync asks again."})
    return results


def _update(client: FalconClient, items: list[tuple[ConnectorPushItem, Wanted]], expires: datetime) -> dict[str, dict[str, Any]]:
    """Change or renew Hawk AI's own IOCs in place, by the id CrowdStrike gave them (the value and type stay)."""

    results: dict[str, dict[str, Any]] = {}
    for start in range(0, len(items), BATCH_SIZE):
        batch = items[start : start + BATCH_SIZE]
        indicators = []
        for row, w in batch:
            ioc = _ioc(w, expires)
            indicators.append({"id": row.external_id, **{k: ioc[k] for k in ("action", "severity", "platforms", "applied_globally", "source", "description", "expiration")}})
        body = client.request("PATCH", "/iocs/entities/indicators/v1", json_body={"comment": "Hawk AI decisions", "indicators": indicators}, what="Custom IOCs")
        by_id = {row.external_id: w.domain for row, w in batch}
        for answer in body.get("resources") or []:
            if not isinstance(answer, dict):
                continue
            ioc_id = str(answer.get("id") or "").strip()
            if ioc_id in by_id:
                results[by_id[ioc_id]] = {"id": ioc_id, "failed": False, "reason": "", "gone": False}
        errors = body.get("errors") or []
        said = _error_text(errors)
        gone = any(int(e.get("code") or 0) == 404 for e in errors)
        for row, w in batch:
            # Not confirmed: the IOC keeps its id (it is still there in CrowdStrike unless CrowdStrike says it is not
            # found) and the next sync asks again.
            missing = gone and str(row.external_id) in said
            results.setdefault(w.domain, {"id": None if missing else row.external_id, "failed": True, "reason": said or "CrowdStrike did not confirm this change; the next sync asks again.", "gone": missing})
    return results


def _delete_ids(client: FalconClient, ids: list[str | None]) -> tuple[set[str], str]:
    """The ids CrowdStrike confirms it deleted (or no longer has), and what it said about the others."""

    clean = [i for i in ids if i]
    confirmed: set[str] = set()
    said: list[str] = []
    for start in range(0, len(clean), BATCH_SIZE):
        batch = clean[start : start + BATCH_SIZE]
        body = client.request("DELETE", "/iocs/entities/indicators/v1?" + "&".join(f"ids={quote(i, safe='')}" for i in batch), what="Custom IOCs")
        listed = {str(r if not isinstance(r, dict) else r.get("id") or "").strip() for r in (body.get("resources") or [])}
        errors = body.get("errors") or []
        text = _error_text(errors)
        not_found = {i for i in batch if any(int(e.get("code") or 0) == 404 and i in str(e.get("message") or "") for e in errors)}
        confirmed |= (listed & set(batch)) | not_found
        if text:
            said.append(text)
    return confirmed, "; ".join(said)[:500]


_SYNC_LOCKS: dict[str, threading.Lock] = {}
_SYNC_LOCKS_GUARD = threading.Lock()


def _connector_lock(connector_id: str) -> threading.Lock:
    with _SYNC_LOCKS_GUARD:
        return _SYNC_LOCKS.setdefault(connector_id, threading.Lock())


def sync(db: Session, *, connector: Connector, **kwargs: Any) -> dict[str, Any]:
    """One sync of a connector at a time: in this process (a lock per connector) and across API processes (the
    connector's row is locked FOR UPDATE on PostgreSQL until the caller commits). A second sync waits its turn."""

    lock = _connector_lock(connector.id)
    if not lock.acquire(timeout=120):
        raise CrowdStrikeError("Another CrowdStrike sync of this connector is still running; try again in a minute.")
    try:
        # The ledger is read after the lock is held, so the second sync plans from what the first one wrote.
        db.execute(select(Connector.id).where(Connector.id == connector.id, Connector.tenant_id == connector.tenant_id).with_for_update())
        return _sync(db, connector=connector, **kwargs)
    finally:
        lock.release()


def _sync(
    db: Session,
    *,
    connector: Connector,
    secrets: dict[str, Any],
    destination_policy: Any,
    approved_plan: str | None = None,
    actor_user_id: str | None = None,
    automatic: bool = False,
    client: Any = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Bring CrowdStrike's custom IOCs in line with Hawk AI's decisions (status needs_preview without approval)."""

    from app.services.audit_service import write_audit_log

    now = now or _now()
    if not ioc_settings(connector.config)["enabled"]:
        raise CrowdStrikeError("Sending Hawk AI blocks to CrowdStrike is off for this connector.")
    plan, settings = _plan_for(db, connector, now=now)
    fingerprint = plan.fingerprint()
    if _needs_approval(connector, plan, settings) and approved_plan != fingerprint:
        result = {
            "status": "needs_preview",
            "at": now.isoformat(),
            "plan_hash": fingerprint,
            "counts": plan.counts(),
            "message": f"{plan.changes} changes wait for an administrator: open Preview, check them and approve.",
        }
        _remember(connector, result, done=False)
        return result

    expires = now + timedelta(days=settings["expiry_days"])
    by_value = {row.item_value: row for row in _ledger(db, connector)}
    counts = {"added": 0, "changed": 0, "renewed": 0, "removed": 0, "failed": 0}
    failures: list[dict[str, str]] = []
    error = ""
    owned = client is None
    try:
        client = client or client_from_connector(connector, secrets, destination_policy=destination_policy)
        changed = {w.domain for _, w in plan.change}
        renewed = {w.domain for _, w in plan.renew}
        # A changed or renewed IOC Hawk AI made is updated in place by its id; one without an id (refused before, or
        # gone) is created. Nothing is deleted to be replaced, so a failure half way never leaves a decision unsent.
        in_place = [(row, w) for row, w in plan.change + plan.renew if row.external_id]
        creating = plan.add + [w for row, w in plan.change + plan.renew if not row.external_id]
        results: dict[str, dict[str, Any]] = {}
        if in_place:
            results.update(_update(client, in_place, expires))
        if creating:
            results.update(_create(client, creating, expires))
        for w in [w for _, w in in_place] + creating:
            outcome = results[w.domain]
            row = by_value.get(w.domain)
            if row is None:
                row = ConnectorPushItem(tenant_id=connector.tenant_id, connector_id=connector.id, kind=KIND, item_value=w.domain, action=w.ioc_action)
                db.add(row)
                by_value[w.domain] = row
            row.last_synced_at = now
            row.app_key = w.app_key[:255]
            row.app_label = w.app_label[:255]
            row.reason = w.reason[:32]
            if outcome["failed"]:
                # The ledger keeps what CrowdStrike has: the old action and id when an update was not confirmed.
                row.state = "failed"
                row.external_id = outcome["id"]
                row.failure_reason = outcome["reason"] or "CrowdStrike refused this IOC."
                counts["failed"] += 1
                failures.append({"value": w.domain, "action": w.ioc_action, "reason": row.failure_reason})
            else:
                row.action = w.ioc_action
                row.state = "active"
                row.failure_reason = ""
                row.external_id = outcome["id"]
                row.expires_at = expires
                counts["changed" if w.domain in changed else "renewed" if w.domain in renewed else "added"] += 1
        if plan.remove:
            confirmed, said = _delete_ids(client, [row.external_id for row in plan.remove])
            for row in plan.remove:
                if not row.external_id or row.external_id in confirmed:
                    db.delete(row)
                    counts["removed"] += 1
                else:
                    # Still in CrowdStrike as far as Hawk AI knows: kept, so the next sync removes it.
                    row.state = "failed"
                    row.failure_reason = (said or "CrowdStrike did not confirm the removal")[:500] + " (the next sync removes it)."
                    row.last_synced_at = now
                    counts["failed"] += 1
                    failures.append({"value": row.item_value, "action": "remove", "reason": row.failure_reason})
    except CrowdStrikeError as exc:
        error = exc.message
    except Exception as exc:  # noqa: BLE001 - never echo a secret; the type is enough
        logger.warning("CrowdStrike IOC sync failed: %s", type(exc).__name__)
        error = f"CrowdStrike could not be reached ({type(exc).__name__}); the next sync tries again."
    finally:
        if owned and client is not None:
            client.close()
    status = "failed" if error else ("partial" if counts["failed"] else "success")
    parts = [f"{counts[k]} {k}" for k in ("added", "changed", "removed", "renewed") if counts[k]]
    message = error or (("CrowdStrike updated: " + ", ".join(parts) + ".") if parts else "CrowdStrike already matches Hawk AI's decisions.")
    if counts["failed"] and not error:
        message += f" {counts['failed']} refused by CrowdStrike (see the list)."
    result = {"status": status, "at": now.isoformat(), "plan_hash": fingerprint, "counts": counts, "failures": failures[:50], "notes": plan.notes, "message": message, "automatic": automatic}
    _remember(connector, result, done=not error)
    write_audit_log(
        db,
        tenant_id=connector.tenant_id,
        actor_user_id=actor_user_id,
        actor_type="system" if automatic or actor_user_id is None else "user",
        action="crowdstrike.iocs.synced",
        resource_type="connector",
        resource_id=connector.id,
        payload={"status": status, "counts": counts, "plan_hash": fingerprint, "automatic": automatic, "error": error[:300]},
    )
    return result


def _remember(connector: Connector, result: dict[str, Any], *, done: bool) -> None:
    meta = dict(connector.metadata_json or {})
    previous = dict(meta.get("crowdstrike_ioc_sync") or {})
    stored = {**result, "synced_once": bool(done or previous.get("synced_once"))}
    if result.get("status") != "needs_preview":
        stored["last_sync"] = {k: result.get(k) for k in ("status", "at", "counts", "message")}
    elif previous.get("last_sync"):
        stored["last_sync"] = previous["last_sync"]
    meta["crowdstrike_ioc_sync"] = stored
    connector.metadata_json = meta


def sync_after_pull(db: Session, *, connector: Connector, secrets: dict[str, Any], destination_policy: Any) -> dict[str, Any] | None:
    if (connector.provider_key or connector.connector_type) != PROVIDER_KEY or not ioc_settings(connector.config)["enabled"]:
        return None
    try:
        return sync(db, connector=connector, secrets=secrets, destination_policy=destination_policy, automatic=True)
    except CrowdStrikeError as exc:
        result = {"status": "failed", "at": _now().isoformat(), "message": exc.message}
        _remember(connector, result, done=False)
        return result


def overview(db: Session, *, connector: Connector) -> dict[str, Any]:
    rows = sorted(_ledger(db, connector), key=lambda r: (r.state != "failed", r.item_value))
    meta = connector.metadata_json or {}
    try:
        cloud = cloud_key(connector.config)
    except CrowdStrikeError:
        cloud = None
    return {
        "settings": ioc_settings(connector.config),
        "cloud": cloud,
        "scope": IOC_SCOPE,
        "active": sum(1 for r in rows if r.state == "active"),
        "failed": sum(1 for r in rows if r.state == "failed"),
        "total": len(rows),
        "last_sync": meta.get("crowdstrike_ioc_sync") or None,
        "preview": meta.get("crowdstrike_ioc_preview") or None,
        "iocs": [
            {
                "value": r.item_value, "action": r.action, "app": r.app_label, "reason": r.reason, "state": r.state,
                "failure_reason": r.failure_reason, "ioc_id": r.external_id, "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            }
            for r in rows[:500]
        ],
    }
