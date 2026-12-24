"""Send Hawk AI's decisions about AI apps to Microsoft Defender for Endpoint as custom indicators (HK-00.03.72).

Opt-in per Defender connector ("Send Hawk AI blocks to Defender", off by default; the app registration needs the
WindowsDefenderATP application permission Ti.ReadWrite.All). Then Defender enforces Hawk AI's decisions on every
onboarded device, in every browser and app, through network protection:

- an AI app blocked in Hawk AI (Protection modes → the app → Access: Blocked) → **Block** on each of its sites;
- an AI app found in discovery whose AI system is not approved (shadow AI, approved_status "unapproved") → **Warn**
  (the person sees Defender's warning page and may go on);
- an AI app allowed for company accounts only → **Audit** (off by default: Defender cannot tell accounts apart, so it
  only records the visits).

An explicit decision on an app wins over discovery; Block wins over Warn over Audit for the same site.

Microsoft's contract (learn.microsoft.com/defender-endpoint/api/import-ti-indicators, batch-delete-ti-indicators and
ti-indicator, checked December 2026): POST {api}/api/indicators/import with {"Indicators": [...]} submits or updates
up to 500 indicators and answers {"value": [{"id", "indicator", "isFailed", "failureReason"}]}, one result per
indicator; POST {api}/api/indicators/BatchDelete with {"IndicatorIds": [...]} (up to 500) answers 204, or 404 when
one id is not found; 30 calls a minute; at most 15,000 active indicators per tenant. Domain and URL indicators need
network protection in block mode and "Custom network indicators" turned on (Settings → Endpoints → Advanced
features). Defender applies Allow over Warn over Block when several indicators match a site.

Hawk AI keeps a ledger (defender_indicators) of what it created, and only ever updates or removes those, never an
indicator an administrator made in the portal. Before the first sync, and whenever a sync would change more than the
preview threshold, nothing is sent until an administrator has seen the preview (what will be added, changed and
removed) and approved that exact plan. Every sync writes an audit event.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.defender_indicator import DefenderIndicator
from app.db.models.monitoring import Connector

logger = logging.getLogger(__name__)

PROVIDER_KEY = "microsoft_defender"
APPLICATION = "Hawk AI"
BATCH_SIZE = 500
#: Defender's limit for the whole tenant; Hawk AI never asks for more than this of its own.
TENANT_INDICATOR_LIMIT = 15_000
DEFAULT_EXPIRY_DAYS = 30
DEFAULT_PREVIEW_THRESHOLD = 25
#: Each sync renews an indicator whose expiry is closer than half its lifetime, so an indicator never lapses while
#: Hawk AI keeps the decision, and a sync does not re-send all of them every time.
RENEW_FRACTION = 0.5
PREVIEW_SAMPLE = 200

ACTIONS = ("Block", "Warn", "Audit")
_RANK = {"Block": 3, "Warn": 2, "Audit": 1}
REASONS = {
    "blocked_app": "Blocked in Hawk AI",
    "unapproved_ai": "AI app not approved (shadow AI)",
    "company_only": "Company accounts only (Defender records visits)",
}

_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
#: Sites far wider than one AI app: a Block on one of these would stop mail, documents or search for everyone. Hawk AI
#: never sends them (an AI app on such a site is listed by its own host, e.g. gemini.google.com).
TOO_BROAD = frozenset(
    {
        "google.com", "microsoft.com", "office.com", "live.com", "outlook.com", "bing.com", "github.com", "apple.com",
        "amazon.com", "amazonaws.com", "azure.com", "windows.net", "cloud.microsoft", "googleapis.com", "gstatic.com",
        "facebook.com", "meta.com", "x.com", "twitter.com", "linkedin.com", "youtube.com", "yahoo.com", "slack.com",
        "zoom.us", "salesforce.com", "cloudflare.com", "akamaihd.net", "sharepoint.com", "office365.com",
        # Sign-in and security services: a Block or Warn on any host under these would stop sign-in or the security
        # tools themselves.
        "microsoftonline.com", "microsoftonline-p.com", "msauth.net", "msftauth.net", "windows.com", "office.net",
        "azureedge.net", "msecnd.net", "googleusercontent.com", "icloud.com", "okta.com", "oktapreview.com",
        "okta-emea.com", "oktacdn.com", "crowdstrike.com", "crowdstrike.mil", "cloudsink.net",
    }
)


def _known_exact_hosts() -> frozenset[str]:
    from app.services.app_protection_service import KNOWN_AI_APPS

    return frozenset(str(d).strip().lower().removeprefix("*.").strip(".") for spec in KNOWN_AI_APPS.values() for d in spec.get("domains") or [])


def too_broad(host: str, tenant_domains: frozenset[str] | set[str] = frozenset()) -> bool:
    """A site under one of the wide domains above (the domain itself or any host below it), or under the tenant's own
    domains, unless it is exactly a site Hawk AI knows as an AI app (gemini.google.com, copilot.microsoft.com)."""

    host = str(host or "").strip().lower().strip(".")
    if not host or host in _known_exact_hosts():
        return False
    return any(host == root or host.endswith(f".{root}") for root in TOO_BROAD | set(tenant_domains))


class IndicatorSyncError(Exception):
    def __init__(self, message: str, *, status: str = "failed") -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _iso(value: datetime | None) -> str | None:
    value = _aware(value)
    return value.isoformat() if value else None


# ── Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────


def indicator_settings(connector_config: dict[str, Any] | None) -> dict[str, Any]:
    """The connector's indicator settings, with their defaults (all off until an administrator turns it on)."""

    config = connector_config or {}
    raw = config.get("defender_indicators") if isinstance(config.get("defender_indicators"), dict) else {}

    def flag(key: str, default: bool) -> bool:
        value = raw.get(key, default)
        return value if isinstance(value, bool) else str(value).strip().lower() in {"1", "true", "yes", "on"}

    def number(key: str, default: int, low: int, high: int) -> int:
        try:
            return max(low, min(high, int(raw.get(key, default))))
        except (TypeError, ValueError):
            return default

    groups = raw.get("device_groups") if isinstance(raw.get("device_groups"), list) else []
    return {
        "enabled": flag("enabled", False),
        "block": flag("block", True),
        "warn": flag("warn", True),
        "audit": flag("audit", False),
        "expiry_days": number("expiry_days", DEFAULT_EXPIRY_DAYS, 1, 365),
        "device_groups": [str(g).strip()[:128] for g in groups if str(g).strip()][:50],
        "generate_alert": flag("generate_alert", False),
        "preview_threshold": number("preview_threshold", DEFAULT_PREVIEW_THRESHOLD, 0, TENANT_INDICATOR_LIMIT),
    }


def clean_settings(payload: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    """Settings from the console, checked; unknown keys are ignored, missing ones keep their current value."""

    merged = dict(indicator_settings({"defender_indicators": current or {}}))
    for key in ("enabled", "block", "warn", "audit", "generate_alert"):
        if key in payload and payload[key] is not None:
            if not isinstance(payload[key], bool):
                raise ValueError(f"{key} must be true or false")
            merged[key] = payload[key]
    for key, low, high in (("expiry_days", 1, 365), ("preview_threshold", 0, TENANT_INDICATOR_LIMIT)):
        if key in payload and payload[key] is not None:
            try:
                value = int(payload[key])
            except (TypeError, ValueError):
                raise ValueError(f"{key} must be a whole number") from None
            if not low <= value <= high:
                raise ValueError(f"{key} must be between {low} and {high}")
            merged[key] = value
    if "device_groups" in payload and payload["device_groups"] is not None:
        groups = payload["device_groups"]
        if isinstance(groups, str):
            groups = [part for part in re.split(r"[,\n]", groups)]
        if not isinstance(groups, list):
            raise ValueError("device_groups must be a list of Defender device group names")
        cleaned = [str(g).strip() for g in groups if str(g).strip()]
        if any(len(g) > 128 for g in cleaned) or len(cleaned) > 50:
            raise ValueError("device_groups: at most 50 names of up to 128 characters")
        merged["device_groups"] = cleaned
    return merged


# ── What Hawk AI wants in Defender ───────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Desired:
    indicator_type: str
    value: str
    action: str
    app_key: str
    app_label: str
    reason: str


def _indicator_for(raw: str, tenant_domains: frozenset[str] | set[str] = frozenset()) -> tuple[str, str] | None:
    """(indicatorType, value) for a site Hawk AI decided on, or None when it is not one Defender should get."""

    text = str(raw or "").strip().lower()
    if not text:
        return None
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    host, _, path = text.partition("/")
    host = host.split(":", 1)[0].strip(".")
    if host.startswith("*."):
        host = host[2:]
    if not _DOMAIN_RE.match(host) or too_broad(host, tenant_domains):
        return None
    if path.strip("/"):
        return "Url", f"https://{host}/{path.strip('/')}"
    return "DomainName", host


def _tenant_domains(db: Session, tenant_id: str) -> frozenset[str]:
    """The tenant's own mail domains (Settings → Account policy → Company domains): never blocked as an AI app."""

    try:
        from app.services.account_identity_service import get_account_policy

        domains = get_account_policy(db, tenant_id=tenant_id).get("corporate_domains") or []
    except Exception:  # noqa: BLE001 - no policy yet: only the fixed list applies
        return frozenset()
    return frozenset(str(d).strip().lower().removeprefix("@").strip(".") for d in domains if str(d).strip())


def desired_indicators(db: Session, *, tenant_id: str, settings: dict[str, Any]) -> tuple[list[Desired], list[str]]:
    """Every indicator Hawk AI's current decisions call for, one per site (the strongest action wins), and notes on
    sites left out (too wide to block)."""

    from app.db.models.shadow_ai import ShadowAIEntity, ShadowAISignal
    from app.services.app_protection_service import app_for_host, app_label, list_app_policies

    notes: list[str] = []
    chosen: dict[tuple[str, str], Desired] = {}
    tenant_domains = _tenant_domains(db, tenant_id)

    def offer(site: str, action: str, app_key: str, label: str, reason: str) -> None:
        found = _indicator_for(site, tenant_domains)
        if found is None:
            clean = str(site or "").strip().lower()
            host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", clean).split("/", 1)[0].split(":", 1)[0].removeprefix("*.")
            if host and too_broad(host, tenant_domains):
                notes.append(f"{clean} ({label}) is not sent: a {action} there would reach far more than this AI app.")
            return
        key = found
        current = chosen.get(key)
        if current is None or _RANK[action] > _RANK[current.action]:
            chosen[key] = Desired(found[0], found[1], action, app_key, label, reason)

    policies = list_app_policies(db, tenant_id=tenant_id)
    decided: set[str] = set()
    for app_key, policy in policies.items():
        decided.add(app_key)
        if policy["access"] == "blocked" and settings["block"]:
            for domain in policy["domains"]:
                offer(domain, "Block", app_key, policy["label"], "blocked_app")
        elif policy["access"] == "company_only" and settings["audit"]:
            for domain in policy["domains"]:
                offer(domain, "Audit", app_key, policy["label"], "company_only")

    if settings["warn"]:
        rows = db.execute(
            select(ShadowAIEntity.id, ShadowAIEntity.canonical_name, ShadowAISignal.domain)
            .join(ShadowAISignal, ShadowAISignal.shadow_ai_entity_id == ShadowAIEntity.id)
            .where(
                ShadowAIEntity.tenant_id == tenant_id,
                ShadowAISignal.tenant_id == tenant_id,
                ShadowAIEntity.approved_status == "unapproved",
                ShadowAISignal.domain.is_not(None),
            )
            .distinct()
        ).all()
        for _entity_id, name, domain in rows:
            known = app_for_host(domain)
            app_key = known or str(domain or "").strip().lower()
            if app_key in decided:
                continue  # an explicit decision on the app wins over discovery
            offer(str(domain), "Warn", app_key, app_label(known) if known else str(name or domain), "unapproved_ai")

    desired = sorted(chosen.values(), key=lambda d: (-_RANK[d.action], d.value))
    if len(desired) > TENANT_INDICATOR_LIMIT:
        notes.append(f"Hawk AI would send {len(desired)} indicators; Defender keeps at most {TENANT_INDICATOR_LIMIT} per tenant, so the first {TENANT_INDICATOR_LIMIT} (Block first) are sent.")
        desired = desired[:TENANT_INDICATOR_LIMIT]
    return desired, list(dict.fromkeys(notes))


# ── The plan: what a sync would add, change and remove ───────────────────────────────────────────────────────────


@dataclass
class Plan:
    add: list[Desired] = field(default_factory=list)
    change: list[tuple[DefenderIndicator, Desired]] = field(default_factory=list)
    renew: list[tuple[DefenderIndicator, Desired]] = field(default_factory=list)
    remove: list[DefenderIndicator] = field(default_factory=list)
    keep: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def changes(self) -> int:
        """What an administrator would see change in Defender (renewals of an unchanged indicator do not count)."""

        return len(self.add) + len(self.change) + len(self.remove)

    def fingerprint(self) -> str:
        rows = sorted(
            [("add", d.indicator_type, d.value, d.action) for d in self.add]
            + [("change", d.indicator_type, d.value, d.action) for _, d in self.change]
            + [("remove", r.indicator_type, r.indicator_value, r.action) for r in self.remove]
        )
        return hashlib.sha256(json.dumps(rows).encode()).hexdigest()[:32]


def compute_plan(desired: list[Desired], ledger: list[DefenderIndicator], *, now: datetime, expiry_days: int) -> Plan:
    plan = Plan()
    by_key = {(row.indicator_type, row.indicator_value): row for row in ledger}
    wanted = {(d.indicator_type, d.value): d for d in desired}
    renew_before = now + timedelta(days=expiry_days * RENEW_FRACTION)
    for key, item in wanted.items():
        row = by_key.get(key)
        if row is None:
            plan.add.append(item)
        elif row.action != item.action:
            plan.change.append((row, item))
        elif row.state != "active" or not row.defender_id:
            plan.change.append((row, item))  # refused last time: asked again
        elif (_aware(row.expires_at) or now) <= renew_before:
            plan.renew.append((row, item))
        else:
            plan.keep += 1
    for key, row in by_key.items():
        if key not in wanted:
            plan.remove.append(row)
    return plan


def _ledger(db: Session, connector: Connector) -> list[DefenderIndicator]:
    return list(
        db.scalars(
            select(DefenderIndicator).where(DefenderIndicator.tenant_id == connector.tenant_id, DefenderIndicator.connector_id == connector.id)
        ).all()
    )


def _plan_for(db: Session, connector: Connector, *, now: datetime) -> tuple[Plan, dict[str, Any]]:
    settings = indicator_settings(connector.config)
    desired, notes = desired_indicators(db, tenant_id=connector.tenant_id, settings=settings)
    plan = compute_plan(desired, _ledger(db, connector), now=now, expiry_days=settings["expiry_days"])
    plan.notes = notes
    return plan, settings


def _row(d: Desired, action: str | None = None) -> dict[str, Any]:
    return {"type": d.indicator_type, "value": d.value, "action": action or d.action, "app": d.app_label, "reason": REASONS.get(d.reason, d.reason)}


def _needs_approval(connector: Connector, plan: Plan, settings: dict[str, Any]) -> bool:
    meta = connector.metadata_json or {}
    first = not (meta.get("indicator_sync") or {}).get("synced_once")
    # An AI app found only by discovery (not decided by an administrator) is never pushed without one seeing it.
    discovered = any(d.reason == "unapproved_ai" for d in plan.add) or any(d.reason == "unapproved_ai" and row.action != d.action for row, d in plan.change)
    return first or discovered or plan.changes > settings["preview_threshold"]


def preview(db: Session, *, connector: Connector, now: datetime | None = None) -> dict[str, Any]:
    """What a sync would do now, without sending anything; kept on the connector so the console can show it."""

    now = now or _now()
    plan, settings = _plan_for(db, connector, now=now)
    body = {
        "computed_at": now.isoformat(),
        "plan_hash": plan.fingerprint(),
        "counts": {"add": len(plan.add), "change": len(plan.change), "remove": len(plan.remove), "renew": len(plan.renew), "unchanged": plan.keep},
        "add": [_row(d) for d in plan.add[:PREVIEW_SAMPLE]],
        "change": [{**_row(d), "from": row.action} for row, d in plan.change[:PREVIEW_SAMPLE]],
        "remove": [{"type": r.indicator_type, "value": r.indicator_value, "action": r.action, "app": r.app_label, "reason": REASONS.get(r.reason, r.reason)} for r in plan.remove[:PREVIEW_SAMPLE]],
        "notes": plan.notes,
        "needs_approval": _needs_approval(connector, plan, settings),
        "threshold": settings["preview_threshold"],
        "enabled": settings["enabled"],
    }
    meta = dict(connector.metadata_json or {})
    meta["indicator_preview"] = {k: body[k] for k in ("computed_at", "plan_hash", "counts", "needs_approval")}
    connector.metadata_json = meta
    return body


# ── Sending ──────────────────────────────────────────────────────────────────────────────────────────────────────


def _payload(d: Desired, settings: dict[str, Any], expires: datetime) -> dict[str, Any]:
    body: dict[str, Any] = {
        "indicatorValue": d.value,
        "indicatorType": d.indicator_type,
        "action": d.action,
        "title": f"Hawk AI: {d.app_label}"[:250],
        "description": f"{REASONS.get(d.reason, d.reason)}. Set by Hawk AI; change the decision in Hawk AI, not here, or the next sync sets it again."[:1000],
        "application": APPLICATION,
        "expirationTime": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "severity": "Medium" if d.action == "Block" else "Informational",
        "recommendedActions": "Use an approved AI app. Ask your security team for access if you need this one.",
        "generateAlert": bool(settings["generate_alert"]),
        "rbacGroupNames": list(settings["device_groups"]),
    }
    return body


def _client(connector: Connector, secrets: dict[str, Any], destination_policy: Any) -> Any:
    from app.services.defender_endpoint_service import DefenderEndpointError, client_from_connector, endpoint_api_enabled

    config = dict(connector.config or {})
    if not endpoint_api_enabled(config):
        raise IndicatorSyncError("Defender for Endpoint API is Off on this connector: choose an API region (or a US Government cloud) to send indicators.")
    try:
        return client_from_connector(config, secrets, destination_policy=destination_policy)
    except DefenderEndpointError as exc:
        raise IndicatorSyncError(exc.message) from None


def _import(client: Any, items: list[tuple[Desired, dict[str, Any]]]) -> dict[str, dict[str, Any]]:
    """Import in batches of 500; the result per indicator value."""

    results: dict[str, dict[str, Any]] = {}
    for start in range(0, len(items), BATCH_SIZE):
        batch = items[start : start + BATCH_SIZE]
        body = client.post("/api/indicators/import", {"Indicators": [payload for _, payload in batch]}, part="indicators")
        answered = body.get("value") if isinstance(body, dict) else body
        seen: set[str] = set()
        for row in answered or []:
            if not isinstance(row, dict):
                continue
            value = str(row.get("indicator") or row.get("indicatorValue") or "").strip().lower()
            seen.add(value)
            results[value] = {
                "id": str(row.get("id") or "") or None,
                "failed": bool(row.get("isFailed")),
                "reason": str(row.get("failureReason") or "")[:500],
            }
        for desired, _ in batch:
            if desired.value.lower() not in seen:
                results[desired.value.lower()] = {"id": None, "failed": True, "reason": "Defender did not answer for this indicator; the next sync asks again."}
    return results


def _delete(client: Any, rows: list[DefenderIndicator]) -> tuple[list[DefenderIndicator], list[tuple[DefenderIndicator, str]]]:
    """Remove Hawk AI's own indicators: BatchDelete by 500, and one by one when Defender says an id is gone (404)."""

    from app.services.defender_endpoint_service import DefenderEndpointError

    removed: list[DefenderIndicator] = []
    failed: list[tuple[DefenderIndicator, str]] = []
    with_id = [row for row in rows if row.defender_id]
    removed.extend(row for row in rows if not row.defender_id)  # never accepted by Defender: nothing to delete there
    for start in range(0, len(with_id), BATCH_SIZE):
        batch = with_id[start : start + BATCH_SIZE]
        try:
            client.post("/api/indicators/BatchDelete", {"IndicatorIds": [row.defender_id for row in batch]}, part="indicators", allow_empty=True)
            removed.extend(batch)
            continue
        except DefenderEndpointError as exc:
            if exc.status != 404:
                failed.extend((row, exc.message) for row in batch)
                continue
        for row in batch:  # one of them was already gone (deleted in the portal, or expired): delete the rest one by one
            try:
                client.delete(f"/api/indicators/{row.defender_id}", part="indicators")
                removed.append(row)
            except DefenderEndpointError as exc:
                if exc.status == 404:
                    removed.append(row)
                else:
                    failed.append((row, exc.message))
    return removed, failed


def sync(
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
    """Bring Defender in line with Hawk AI's decisions. Refuses (status needs_preview) when the plan needs an
    administrator's approval and ``approved_plan`` is not that plan's fingerprint."""

    from app.services.audit_service import write_audit_log
    from app.services.defender_endpoint_service import DefenderEndpointError

    now = now or _now()
    settings = indicator_settings(connector.config)
    if not settings["enabled"]:
        raise IndicatorSyncError("Sending Hawk AI blocks to Defender is off for this connector.", status="off")
    plan, settings = _plan_for(db, connector, now=now)
    fingerprint = plan.fingerprint()
    if _needs_approval(connector, plan, settings) and approved_plan != fingerprint:
        result = {
            "status": "needs_preview",
            "at": now.isoformat(),
            "plan_hash": fingerprint,
            "counts": {"add": len(plan.add), "change": len(plan.change), "remove": len(plan.remove), "renew": len(plan.renew), "unchanged": plan.keep},
            "message": (
                f"{plan.changes} changes wait for an administrator: open Preview, check them and approve."
                if (connector.metadata_json or {}).get("indicator_sync", {}).get("synced_once")
                else "The first sync waits for an administrator: open Preview, check what will be sent and approve."
            ),
        }
        _remember(connector, result, keep_synced_once=True)
        return result

    expires = now + timedelta(days=settings["expiry_days"])
    sending: list[tuple[Desired, dict[str, Any]]] = [(d, _payload(d, settings, expires)) for d in plan.add]
    sending += [(d, _payload(d, settings, expires)) for _, d in plan.change]
    sending += [(d, _payload(d, settings, expires)) for _, d in plan.renew]
    by_key = {(row.indicator_type, row.indicator_value): row for row in _ledger(db, connector)}
    failures: list[dict[str, str]] = []
    counts = {"added": 0, "changed": 0, "renewed": 0, "removed": 0, "failed": 0}
    error = ""
    owned = client is None
    try:
        client = client or _client(connector, secrets, destination_policy)
        results = _import(client, sending) if sending else {}
        changed_keys = {(d.indicator_type, d.value) for _, d in plan.change}
        renewed_keys = {(d.indicator_type, d.value) for _, d in plan.renew}
        for desired, _ in sending:
            key = (desired.indicator_type, desired.value)
            outcome = results.get(desired.value.lower()) or {"id": None, "failed": True, "reason": "no answer"}
            row = by_key.get(key)
            if row is None:
                row = DefenderIndicator(tenant_id=connector.tenant_id, connector_id=connector.id, indicator_type=desired.indicator_type, indicator_value=desired.value, action=desired.action)
                db.add(row)
                by_key[key] = row
            row.action = desired.action
            row.app_key = desired.app_key[:255]
            row.app_label = desired.app_label[:255]
            row.reason = desired.reason
            row.last_synced_at = now
            if outcome["failed"]:
                row.state = "failed"
                row.failure_reason = outcome["reason"] or "Defender refused this indicator."
                counts["failed"] += 1
                failures.append({"value": desired.value, "action": desired.action, "reason": row.failure_reason})
            else:
                row.state = "active"
                row.failure_reason = ""
                row.defender_id = outcome["id"] or row.defender_id
                row.expires_at = expires
                counts["changed" if key in changed_keys else "renewed" if key in renewed_keys else "added"] += 1
        removed, remove_failed = _delete(client, plan.remove) if plan.remove else ([], [])
        for row in removed:
            db.delete(row)
        counts["removed"] = len(removed)
        for row, message in remove_failed:
            counts["failed"] += 1
            failures.append({"value": row.indicator_value, "action": "remove", "reason": message})
    except IndicatorSyncError as exc:
        error = exc.message
    except DefenderEndpointError as exc:
        error = exc.message
    finally:
        if owned and client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass

    done = not error
    status = "failed" if error else ("partial" if counts["failed"] else "success")
    message = error or _sentence(counts)
    result = {
        "status": status,
        "at": now.isoformat(),
        "plan_hash": fingerprint,
        "counts": counts,
        "failures": failures[:50],
        "notes": plan.notes,
        "message": message,
        "automatic": automatic,
    }
    _remember(connector, result, keep_synced_once=not done, synced_once=done)
    write_audit_log(
        db,
        tenant_id=connector.tenant_id,
        actor_user_id=actor_user_id,
        actor_type="system" if automatic or actor_user_id is None else "user",
        action="defender.indicators.synced",
        resource_type="connector",
        resource_id=connector.id,
        payload={"status": status, "counts": counts, "plan_hash": fingerprint, "automatic": automatic, "error": error[:300] if error else ""},
    )
    return result


def _sentence(counts: dict[str, int]) -> str:
    parts = [f"{counts[k]} {label}" for k, label in (("added", "added"), ("changed", "changed"), ("removed", "removed"), ("renewed", "renewed")) if counts.get(k)]
    text = ("Defender updated: " + ", ".join(parts) + ".") if parts else "Defender already matches Hawk AI's decisions."
    if counts.get("failed"):
        text += f" {counts['failed']} refused by Defender (see the list)."
    return text


def _remember(connector: Connector, result: dict[str, Any], *, keep_synced_once: bool, synced_once: bool = False) -> None:
    meta = dict(connector.metadata_json or {})
    previous = dict(meta.get("indicator_sync") or {})
    stored = {**result, "synced_once": bool(synced_once or (keep_synced_once and previous.get("synced_once")))}
    if result.get("status") == "needs_preview" and previous.get("last_sync"):
        stored["last_sync"] = previous["last_sync"]
    elif result.get("status") != "needs_preview":
        stored["last_sync"] = {k: result.get(k) for k in ("status", "at", "counts", "message")}
    meta["indicator_sync"] = stored
    connector.metadata_json = meta


def sync_after_pull(db: Session, *, connector: Connector, secrets: dict[str, Any], destination_policy: Any) -> dict[str, Any] | None:
    """After a Defender pull: when sending is on, sync without asking if the plan needs no approval (the first sync
    and big changes always wait for one). Never raises: a failure is kept on the connector."""

    if (connector.provider_key or connector.connector_type) != PROVIDER_KEY or not indicator_settings(connector.config)["enabled"]:
        return None
    try:
        return sync(db, connector=connector, secrets=secrets, destination_policy=destination_policy, automatic=True)
    except IndicatorSyncError as exc:
        result = {"status": exc.status, "at": _now().isoformat(), "message": exc.message}
        _remember(connector, result, keep_synced_once=True)
        return result
    except Exception as exc:  # noqa: BLE001 - the pull itself already succeeded
        logger.warning("Defender indicator sync failed: %s", type(exc).__name__, exc_info=True)
        result = {"status": "failed", "at": _now().isoformat(), "message": f"The indicator sync failed ({type(exc).__name__}); the next pull tries again."}
        _remember(connector, result, keep_synced_once=True)
        return result


def ledger_rows(db: Session, *, connector: Connector, limit: int = 500) -> list[dict[str, Any]]:
    rows = sorted(_ledger(db, connector), key=lambda r: (-_RANK.get(r.action, 0), r.indicator_value))[:limit]
    return [
        {
            "type": r.indicator_type,
            "value": r.indicator_value,
            "action": r.action,
            "app": r.app_label,
            "reason": REASONS.get(r.reason, r.reason),
            "state": r.state,
            "failure_reason": r.failure_reason,
            "defender_id": r.defender_id,
            "expires_at": _iso(r.expires_at),
            "last_synced_at": _iso(r.last_synced_at),
        }
        for r in rows
    ]


def overview(db: Session, *, connector: Connector) -> dict[str, Any]:
    meta = connector.metadata_json or {}
    rows = _ledger(db, connector)
    by_action = {action: sum(1 for r in rows if r.action == action and r.state == "active") for action in ACTIONS}
    return {
        "settings": indicator_settings(connector.config),
        "permission": "Ti.ReadWrite.All",
        "active": by_action,
        "failed": sum(1 for r in rows if r.state == "failed"),
        "total": len(rows),
        "last_sync": meta.get("indicator_sync") or None,
        "preview": meta.get("indicator_preview") or None,
        "limit": TENANT_INDICATOR_LIMIT,
        "indicators": ledger_rows(db, connector=connector),
    }
