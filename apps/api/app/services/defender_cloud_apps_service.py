"""Microsoft Defender for Cloud Apps: the AI apps Cloud Discovery found, and which of them Hawk AI has decided on
(HK-00.03.76).

Read (opt-in per Defender connector, "Read Defender for Cloud Apps discovery"; Microsoft Graph application permission
CloudApp-Discovery.Read.All, admin consent):

- GET {graph}/beta/security/dataDiscovery/cloudAppDiscovery/uploadedStreams: the Cloud Discovery streams (the
  continuous reports fed by Defender for Endpoint, and uploaded firewall logs);
- GET {graph}/beta/security/dataDiscovery/cloudAppDiscovery/uploadedStreams/{id}/aggregatedAppsDetails(period=
  duration'P30D'): the apps discovered on each stream in the last 30 days, with their category, risk score, users,
  domains and first and last seen time (learn.microsoft.com/graph/api/security-cloudappdiscoveryreport-list-
  aggregatedappsdetails, beta; checked December 2026).

The apps in the "Generative AI" category, and every app whose domain is an AI app Hawk AI knows, become connector
items (Integrations → the Defender connector → Fetched items, type "cloud_app") and reach shadow-AI discovery once
per app, like the AI software Defender for Endpoint finds on devices.

Decisions back to Defender for Cloud Apps: Microsoft publishes no API to tag an app Sanctioned or Unsanctioned (the
Cloud app catalog does it in the portal; neither the Graph cloudAppDiscovery API nor the Defender for Cloud Apps REST
API documents a tag write). Hawk AI therefore never writes tags. Per discovered AI app it shows the tag that matches
Hawk AI's decision (blocked → Unsanctioned, not approved → Monitored, approved → Sanctioned), with a link to the app in
the Defender portal and a CSV. An administrator previews the tag changes and approves them (the plan's hash must still
match): the approval is kept in a ledger (connector_push_items, kind "mdca_tag") and the audit log, each tag "to
apply" until Cloud Discovery reports it on the app, then "applied". A decision lifted later shows as a tag to remove.
Enforcement on devices does not wait for the tag: "Send Hawk AI blocks to Defender" (defender_indicator_service,
HK-00.03.72) already puts the same sites in Defender for Endpoint as Block or Warn indicators, which is what an
Unsanctioned tag does through network protection.
"""

from __future__ import annotations

import csv
import hashlib
import io
import logging
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.monitoring import Connector, ConnectorItem

logger = logging.getLogger(__name__)

PERMISSION = "CloudApp-Discovery.Read.All"
STREAMS_PATH = "/beta/security/dataDiscovery/cloudAppDiscovery/uploadedStreams"
PERIOD = "P30D"
MAX_STREAMS = 20
MAX_APPS_PER_STREAM = 5000
ITEM_TYPE = "cloud_app"
GENERATIVE_AI_CATEGORIES = ("generative ai", "ai model provider", "ai")
#: Hawk AI's decision → the Defender for Cloud Apps tag that says the same.
TAG_FOR_DECISION = {"blocked": "Unsanctioned", "unapproved": "Monitored", "approved": "Sanctioned"}
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~:@!$&'()*+,;=-]{1,200}$")


class CloudAppsError(Exception):
    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def path_segment(value: Any) -> str:
    """One URL path segment from a value a vendor answered with: never "." or "..", never a "/"; percent-encoded."""

    text = str(value or "").strip()
    if not text or text in {".", ".."} or "/" in text or "\\" in text or not _SEGMENT_RE.match(text):
        raise CloudAppsError("Defender for Cloud Apps answered an id Hawk AI does not use in an address.")
    return quote(text, safe="")


# ── Settings ─────────────────────────────────────────────────────────────────────────────────────────────────────


def settings_of(connector_config: dict[str, Any] | None) -> dict[str, Any]:
    raw = (connector_config or {}).get("defender_cloud_apps")
    raw = raw if isinstance(raw, dict) else {}
    value = raw.get("enabled", False)
    return {"enabled": value if isinstance(value, bool) else str(value).strip().lower() in {"1", "true", "yes", "on"}}


def clean_settings(payload: dict[str, Any]) -> dict[str, Any]:
    unknown = set(payload) - {"enabled"}
    if unknown:
        raise ValueError(f"Unknown setting: {', '.join(sorted(unknown))}")
    if "enabled" in payload and not isinstance(payload["enabled"], bool):
        raise ValueError("enabled must be true or false")
    return {"enabled": bool(payload.get("enabled", False))}


# ── Reading ──────────────────────────────────────────────────────────────────────────────────────────────────────


def graph_client(connector_config: dict[str, Any], secrets: dict[str, Any], *, destination_policy: Any) -> Any:
    """The Defender connector's app registration, signed in to Microsoft Graph of its cloud (fixed host per cloud)."""

    from app.services.defender_endpoint_service import (
        DefenderEndpointClient,
        DefenderEndpointError,
        cloud_for,
        credentials_from,
        graph_scope_for,
        login_url_for,
    )

    creds = credentials_from(connector_config, secrets)
    certificate = bool(creds["certificate_pem"] and creds["private_key_pem"])
    if not creds["tenant_id"] or not creds["client_id"] or not (creds["client_secret"] or certificate or creds["client_assertion"]):
        raise CloudAppsError("Defender for Cloud Apps needs the tenant ID, client ID and client secret (or certificate) of the Defender connector's app registration.")
    try:
        graph = cloud_for(connector_config)["graph"]
    except (KeyError, ValueError) as exc:
        raise CloudAppsError(str(exc)) from None
    destination_policy.validate(graph, source="monitoring:microsoft_defender")
    try:
        return DefenderEndpointClient(
            tenant_id=creds["tenant_id"],
            client_id=creds["client_id"],
            client_secret=creds["client_secret"],
            client_assertion=None if certificate else creds["client_assertion"],
            certificate_pem=creds["certificate_pem"] if certificate else None,
            private_key_pem=creds["private_key_pem"] if certificate else None,
            api_url=graph,
            destination_policy=destination_policy,
            token_url=login_url_for(connector_config, creds["tenant_id"]),
            scope=graph_scope_for(connector_config),
            graph_url=graph,
        )
    except DefenderEndpointError as exc:
        raise CloudAppsError(exc.message) from None


def _get(client: Any, path: str) -> list[dict[str, Any]]:
    from app.services.defender_endpoint_service import DefenderEndpointError

    try:
        return client.paged(path, part="cloud_apps", max_records=MAX_APPS_PER_STREAM, max_pages=50)
    except DefenderEndpointError as exc:
        if exc.status == 403:
            raise CloudAppsError(f"Defender for Cloud Apps: Missing {PERMISSION} (Microsoft Graph application permission, admin consent).", status=403) from None
        if exc.status in {400, 404}:
            raise CloudAppsError(
                "Defender for Cloud Apps: Microsoft Graph has no Cloud Discovery data for this tenant (is Defender for Cloud Apps licensed, "
                "and Cloud Discovery fed by Defender for Endpoint or a log upload?).",
                status=exc.status,
            ) from None
        raise CloudAppsError(exc.message.replace("cloud_apps:", "Defender for Cloud Apps:").replace("Defender for Endpoint", "Microsoft Graph"), status=exc.status) from None


def _domains(row: dict[str, Any]) -> list[str]:
    raw = row.get("domains")
    if not isinstance(raw, list):
        info = row.get("appInfo") if isinstance(row.get("appInfo"), dict) else {}
        raw = info.get("domains") if isinstance(info.get("domains"), list) else []
    out = []
    for value in raw:
        host = str(value or "").strip().lower().removeprefix("*.").strip(".")
        if host and re.match(r"^[a-z0-9.-]{3,253}$", host):
            out.append(host)
    return list(dict.fromkeys(out))[:20]


def is_ai_app(row: dict[str, Any]) -> tuple[bool, str]:
    """(True, Hawk AI's app key or "") when Cloud Discovery's app is an AI app."""

    from app.services.app_protection_service import app_for_host

    for domain in _domains(row):
        known = app_for_host(domain)
        if known:
            return True, known
    category = str(row.get("category") or "").strip().lower().replace("_", " ")
    category = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", str(row.get("category") or "")).strip().lower() if not category else category
    return (category in GENERATIVE_AI_CATEGORIES or "generative" in category), ""


def read_discovered_ai_apps(client: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Every AI app on every Cloud Discovery stream (merged by app id: users and traffic summed, the widest dates)."""

    notes: list[str] = []
    streams = _get(client, STREAMS_PATH)[:MAX_STREAMS]
    apps: dict[str, dict[str, Any]] = {}
    for stream in streams:
        stream_id = path_segment(stream.get("id"))
        rows = _get(client, f"{STREAMS_PATH}/{stream_id}/aggregatedAppsDetails(period=duration'{PERIOD}')")
        if getattr(client, "last_truncated", False):
            notes.append(f"Stream {str(stream.get('displayName') or stream.get('id'))[:80]}: {client.last_note}.")
        for row in rows:
            ai, app_key = is_ai_app(row)
            app_id = str(row.get("id") or "").strip()
            if not ai or not app_id:
                continue
            current = apps.get(app_id)
            entry = {
                "app_id": app_id,
                "name": str(row.get("displayName") or app_id)[:255],
                "category": str(row.get("category") or "")[:128],
                "risk_score": row.get("riskScore"),
                "users": int(row.get("userCount") or 0),
                "transactions": int(row.get("transactionCount") or 0),
                "upload_bytes": int(row.get("uploadNetworkTrafficInBytes") or 0),
                "first_seen": str(row.get("firstSeenDateTime") or ""),
                "last_seen": str(row.get("lastSeenDateTime") or ""),
                "domains": _domains(row),
                "app_key": app_key,
                "tags": sorted({str(t).strip() for t in (row.get("tags") or []) if isinstance(t, str) and str(t).strip()})[:10] if isinstance(row.get("tags"), list) else [],
                "streams": [str(stream.get("displayName") or stream.get("id") or "")[:120]],
            }
            if current is None:
                apps[app_id] = entry
            else:
                current["users"] += entry["users"]
                current["transactions"] += entry["transactions"]
                current["upload_bytes"] += entry["upload_bytes"]
                current["first_seen"] = min(filter(None, [current["first_seen"], entry["first_seen"]]), default="")
                current["last_seen"] = max(filter(None, [current["last_seen"], entry["last_seen"]]), default="")
                current["domains"] = list(dict.fromkeys(current["domains"] + entry["domains"]))[:20]
                current["tags"] = sorted(set(current["tags"]) | set(entry["tags"]))[:10]
                current["streams"] = list(dict.fromkeys(current["streams"] + entry["streams"]))[:10]
    return sorted(apps.values(), key=lambda a: (-a["users"], a["name"].lower())), notes


def _portal(connector_config: dict[str, Any]) -> str:
    from app.services.defender_endpoint_service import cloud_for

    return cloud_for(connector_config)["portal"]


def to_items(apps: list[dict[str, Any]], connector_config: dict[str, Any]) -> list[dict[str, Any]]:
    portal = _portal(connector_config)
    items = []
    for app in apps:
        items.append(
            {
                "item_type": ITEM_TYPE,
                "external_id": f"mdca:{app['app_id']}"[:255],
                "title": app["name"],
                "severity": "",
                "status": "discovered",
                "category": app["category"],
                "url": f"{portal}/cloudapps/app-catalog?appId={quote(app['app_id'], safe='')}",
                "observed_at": app["last_seen"],
                "details": {k: app[k] for k in ("app_id", "risk_score", "users", "transactions", "upload_bytes", "first_seen", "last_seen", "app_key")}
                | {"domains": ", ".join(app["domains"]), "streams": ", ".join(app["streams"])},
            }
        )
    return items


def discovery_payloads(apps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for app in apps:
        external_id = f"mdca:{app['app_id']}"[:255]
        out.append(
            {
                "_item": (ITEM_TYPE, external_id),
                "source_surface": "endpoint",
                "source_event_id": external_id,
                "tool_name": app["name"],
                "app_name": app["name"],
                "destination_domain": app["domains"][0] if app["domains"] else None,
                "tool_category": "cloud_app",
                "severity": "medium",
                "correlation_id": f"mdca-{hashlib.sha256(app['app_id'].encode()).hexdigest()[:24]}",
                "discovery_source": "microsoft_defender_for_cloud_apps",
            }
        )
    return out


def refresh(db: Session, *, connector: Connector, secrets: dict[str, Any], destination_policy: Any, client: Any = None, now: datetime | None = None) -> dict[str, Any]:
    """Read Cloud Discovery now: store the AI apps as connector items, hand new ones to shadow-AI discovery and keep
    the outcome on the connector. Never raises a vendor error: it is kept on the connector and returned."""

    from app.services.connector_item_service import store_items
    from app.services.monitoring_service import _ingest_endpoint_discovery

    now = now or datetime.now(timezone.utc)
    config = dict(connector.config or {})
    owned = client is None
    outcome: dict[str, Any] = {"at": now.isoformat()}
    try:
        client = client or graph_client(config, secrets, destination_policy=destination_policy)
        apps, notes = read_discovered_ai_apps(client)
        handed = _ingest_endpoint_discovery(db, tenant_id=connector.tenant_id, connector=connector, payloads=discovery_payloads(apps))
        store_items(db, connector=connector, items=to_items(apps, config), seen_at=now)
        confirm_applied_tags(db, connector=connector, apps_with_tags={a["app_id"]: set(a["tags"]) for a in apps if a["tags"]})
        outcome |= {"status": "success", "apps": len(apps), "new_to_discovery": handed, "notes": notes, "message": f"{len(apps)} AI apps found by Cloud Discovery in the last 30 days."}
    except CloudAppsError as exc:
        outcome |= {"status": "failed", "message": exc.message}
    except Exception as exc:  # noqa: BLE001 - the Defender pull itself already succeeded
        logger.warning("Defender for Cloud Apps read failed: %s", type(exc).__name__)
        outcome |= {"status": "failed", "message": f"Defender for Cloud Apps could not be read ({type(exc).__name__}); the next pull tries again."}
    finally:
        if owned and client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
    meta = dict(connector.metadata_json or {})
    meta["cloud_apps"] = outcome
    connector.metadata_json = meta
    return outcome


def refresh_after_pull(db: Session, *, connector: Connector, secrets: dict[str, Any], destination_policy: Any) -> dict[str, Any] | None:
    if (connector.provider_key or connector.connector_type) != "microsoft_defender" or not settings_of(connector.config)["enabled"]:
        return None
    return refresh(db, connector=connector, secrets=secrets, destination_policy=destination_policy)


# ── Hawk AI's decisions next to Cloud Discovery's apps ──────────────────────────────────────────────────────────


def _decision_for(db: Session, tenant_id: str, app: dict[str, Any], policies: dict[str, dict[str, Any]], unapproved: set[str], approved: set[str]) -> str:
    key = str(app.get("app_key") or "")
    if key and key in policies:
        access = policies[key]["access"]
        if access == "blocked":
            return "blocked"
        return "approved"
    domains = [d.strip() for d in str(app.get("domains") or "").split(",") if d.strip()]
    if any(d in unapproved for d in domains):
        return "unapproved"
    if any(d in approved for d in domains):
        return "approved"
    return ""


def tag_plan(db: Session, *, connector: Connector, limit: int = 1000) -> dict[str, Any]:
    """Per discovered AI app: Hawk AI's decision and the Defender for Cloud Apps tag that matches it."""

    from app.db.models.shadow_ai import ShadowAIEntity, ShadowAISignal
    from app.services.app_protection_service import list_app_policies

    tenant_id = connector.tenant_id
    policies = list_app_policies(db, tenant_id=tenant_id)
    rows = db.execute(
        select(ShadowAIEntity.approved_status, ShadowAISignal.domain)
        .join(ShadowAISignal, ShadowAISignal.shadow_ai_entity_id == ShadowAIEntity.id)
        .where(ShadowAIEntity.tenant_id == tenant_id, ShadowAISignal.tenant_id == tenant_id, ShadowAISignal.domain.is_not(None))
        .distinct()
    ).all()
    unapproved = {str(d).lower() for s, d in rows if s == "unapproved"}
    approved = {str(d).lower() for s, d in rows if s == "approved"}
    items = db.scalars(
        select(ConnectorItem).where(ConnectorItem.tenant_id == tenant_id, ConnectorItem.connector_id == connector.id, ConnectorItem.item_type == ITEM_TYPE)
    ).all()
    out = []
    for item in items:
        details = dict(item.details or {})
        decision = _decision_for(db, tenant_id, details, policies, unapproved, approved)
        out.append(
            {
                "app_id": str(details.get("app_id") or ""),
                "name": item.title,
                "category": item.category,
                "users": details.get("users") or 0,
                "domains": details.get("domains") or "",
                "decision": decision or "none",
                "tag": TAG_FOR_DECISION.get(decision, ""),
                "url": item.url,
                "last_seen": details.get("last_seen") or "",
            }
        )
    out.sort(key=lambda r: ({"blocked": 0, "unapproved": 1, "approved": 2}.get(r["decision"], 3), -int(r["users"] or 0), r["name"].lower()))
    return {
        "settings": settings_of(connector.config),
        "permission": PERMISSION,
        "last_read": (connector.metadata_json or {}).get("cloud_apps") or None,
        "counts": {
            "apps": len(out),
            "unsanctioned": sum(1 for r in out if r["tag"] == "Unsanctioned"),
            "monitored": sum(1 for r in out if r["tag"] == "Monitored"),
            "sanctioned": sum(1 for r in out if r["tag"] == "Sanctioned"),
            "undecided": sum(1 for r in out if not r["tag"]),
        },
        "tagging": (
            "Microsoft publishes no API to tag apps in Defender for Cloud Apps, so Hawk AI does not write tags: apply the "
            "suggested tag in the Cloud app catalog (the link on each app). Defender for Endpoint enforces Hawk AI's "
            "blocks without the tag when 'Send Hawk AI blocks to Defender' is on."
        ),
        "apps": out[:limit],
    }


def _csv_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def tag_plan_csv(plan: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(("App", "App id", "Category", "Users", "Domains", "Hawk AI decision", "Suggested tag", "Last seen", "Link"))
    for row in plan["apps"]:
        writer.writerow([_csv_safe(v) for v in (row["name"], row["app_id"], row["category"], row["users"], row["domains"], row["decision"], row["tag"], row["last_seen"], row["url"])])
    return buffer.getvalue()


# ── The tag ledger: Hawk AI's approved tag decisions, and whether Cloud Discovery shows them applied ────────────────

TAG_KIND = "mdca_tag"


def _ledger(db: Session, connector: Connector) -> list[Any]:
    from app.db.models.connector_push import ConnectorPushItem

    return list(
        db.scalars(
            select(ConnectorPushItem).where(
                ConnectorPushItem.tenant_id == connector.tenant_id, ConnectorPushItem.connector_id == connector.id, ConnectorPushItem.kind == TAG_KIND
            )
        ).all()
    )


def _tag_changes(db: Session, connector: Connector) -> dict[str, Any]:
    plan = tag_plan(db, connector=connector, limit=100_000)
    wanted = {row["app_id"]: row for row in plan["apps"] if row["tag"] and row["app_id"]}
    ledger = {row.item_value: row for row in _ledger(db, connector)}
    add = [wanted[k] for k in sorted(wanted) if k not in ledger]
    change = [{**wanted[k], "from": ledger[k].action} for k in sorted(wanted) if k in ledger and ledger[k].action != wanted[k]["tag"].lower()]
    remove = [{"app_id": k, "name": r.app_label, "tag": r.action.capitalize()} for k, r in sorted(ledger.items()) if k not in wanted]
    rows = sorted([("add", r["app_id"], r["tag"]) for r in add] + [("change", r["app_id"], r["tag"]) for r in change] + [("remove", r["app_id"], r["tag"]) for r in remove])
    import json

    return {
        "plan_hash": hashlib.sha256(json.dumps(rows).encode()).hexdigest()[:32],
        "add": add,
        "change": change,
        "remove": remove,
        "counts": {"add": len(add), "change": len(change), "remove": len(remove), "unchanged": len(wanted) - len(add) - len(change)},
    }


def tag_preview(db: Session, *, connector: Connector, now: datetime | None = None) -> dict[str, Any]:
    """The tag decisions an approval would record (nothing is sent): kept on the connector for the approval."""

    now = now or datetime.now(timezone.utc)
    body = _tag_changes(db, connector) | {"computed_at": now.isoformat()}
    meta = dict(connector.metadata_json or {})
    meta["cloud_apps_tag_preview"] = {k: body[k] for k in ("computed_at", "plan_hash", "counts")}
    connector.metadata_json = meta
    return {**body, "add": body["add"][:200], "change": body["change"][:200], "remove": body["remove"][:200]}


def tag_approve(db: Session, *, connector: Connector, plan_hash: str, actor_user_id: str | None, now: datetime | None = None) -> dict[str, Any]:
    """Record the previewed tag decisions in the ledger, only when the plan is still the one previewed."""

    from app.db.models.connector_push import ConnectorPushItem
    from app.services.audit_service import write_audit_log

    now = now or datetime.now(timezone.utc)
    stored = ((connector.metadata_json or {}).get("cloud_apps_tag_preview") or {}).get("plan_hash")
    changes = _tag_changes(db, connector)
    if not plan_hash or plan_hash != stored or plan_hash != changes["plan_hash"]:
        return {"status": "needs_preview", "message": "The decisions changed since the preview: preview again, then approve."}
    ledger = {row.item_value: row for row in _ledger(db, connector)}
    for row in changes["add"] + changes["change"]:
        item = ledger.get(row["app_id"])
        if item is None:
            item = ConnectorPushItem(tenant_id=connector.tenant_id, connector_id=connector.id, kind=TAG_KIND, item_value=row["app_id"][:512], action="")
            db.add(item)
        item.action = row["tag"].lower()
        item.app_label = str(row["name"])[:255]
        item.reason = str(row["decision"])[:32]
        item.state = "to_apply"
        item.failure_reason = ""
        item.last_synced_at = now
    for row in changes["remove"]:
        db.delete(ledger[row["app_id"]])
    db.flush()
    write_audit_log(
        db,
        tenant_id=connector.tenant_id,
        actor_user_id=actor_user_id,
        actor_type="user" if actor_user_id else "system",
        action="defender.cloud_apps.tags_approved",
        resource_type="connector",
        resource_id=connector.id,
        payload={"counts": changes["counts"], "plan_hash": plan_hash},
    )
    meta = dict(connector.metadata_json or {})
    meta.pop("cloud_apps_tag_preview", None)
    connector.metadata_json = meta
    return {"status": "approved", "counts": changes["counts"], "message": "Recorded. Apply each tag in the Cloud app catalog (the link on each app); Hawk AI marks it applied when Cloud Discovery reports the tag."}


def confirm_applied_tags(db: Session, *, connector: Connector, apps_with_tags: dict[str, set[str]]) -> int:
    """Mark approved tags as applied when Cloud Discovery reports them on the app (when Graph returns tags)."""

    confirmed = 0
    for item in _ledger(db, connector):
        tags = {t.lower() for t in apps_with_tags.get(item.item_value, set())}
        if not tags:
            continue
        state = "applied" if item.action in tags else "to_apply"
        if state != item.state:
            item.state = state
            confirmed += state == "applied"
    return confirmed


def tag_ledger(db: Session, *, connector: Connector, limit: int = 500) -> list[dict[str, Any]]:
    return [
        {"app_id": r.item_value, "app": r.app_label, "tag": r.action.capitalize(), "decision": r.reason, "state": r.state, "approved_at": r.last_synced_at.isoformat() if r.last_synced_at else None}
        for r in sorted(_ledger(db, connector), key=lambda r: (r.state, r.app_label.lower()))[:limit]
    ]
