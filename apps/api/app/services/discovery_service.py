"""Discovered AI applications (``discovery_applications``): one record per app.

An app is keyed by its provider-catalogue entry (``deepseek_chat``), whatever name it was seen under: the host the
browser extension or DNS saw (``chat.deepseek.com``), the product name a connector reported (``DeepSeek Chat``) or the
provider id itself. The hosts it was seen on are attributes of that record (``metadata_json.observed_domains``), so
approving, warning on or blocking the app is one decision that the browser extension applies to every one of its
hosts. An app outside the catalogue is keyed by its normalised name, as before.

Older releases stored a host record next to the provider record. ``group_discovery_applications`` merges them when
they are read (the discovery list, QuickScan, the extension's policy sync), and ``consolidate_discovery_application``
folds them into the catalogue record when someone decides on the app; ingestion never creates them again. Names of
Hawk AI's own plumbing (``INTERNAL_TOOL_KEYS``) never become a record.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.ai_system import AISystem
from app.db.models.discovery import DiscoveryApplication
from app.db.models.finding import Finding
from app.db.models.user import UserTenantRole
from app.services.audit_service import write_audit_log
from app.services.evidence_service import create_evidence_node
from app.services.provider_catalog import (
    LOCAL_HOSTS,
    catalog_entry,
    classify_destination,
    entries_for_name,
    entry_ai_domains,
    is_shared_host,
)
from app.services.provider_catalog.model import ProviderCatalogObject
from app.services.simulation_scheduler_service import schedule_for_high_risk_tier


APPLICATION_STATUSES = {"discovered", "monitoring", "approved", "blocked"}
RISK_TIERS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
#: Names of Hawk AI's own plumbing, never an AI app: a drift alert on a monitoring signal files a finding with ai_tool
#: "monitoring_signal_ingest", the extension reports itself, and so on. Discovery creates no record for them, and the
#: readers (the discovery list, QuickScan, the extension's policy sync) leave out the records older releases made.
INTERNAL_TOOL_KEYS = frozenset(
    {
        "monitoring_signal_ingest",
        "unknown_ai_system",
        "unknown_tool",
        "unknown",
        "browser_extension",
        "hawk_extension",
        "extension_local",
        "localhost",
    }
)
#: When records of one app disagree (records made before discovery keyed apps by their catalogue entry), the stricter
#: decision shows and is kept: a block, then an approval, then a warning.
STATUS_RANK = {"blocked": 4, "approved": 3, "monitoring": 2, "discovered": 1}
#: Decisions an admin makes (Discovery page, QuickScan): Approve, Keep monitoring / Warn, Block. New evidence (a
#: finding, a runtime event, extension telemetry, a DNS or proxy hit) never changes them; a record evidence creates is
#: always "discovered", so "monitoring" means someone chose it.
DECIDED_STATUSES = frozenset({"approved", "monitoring", "blocked"})
_TIER_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def tool_key_for_name(tool_name: str) -> str:
    raw = str(tool_name or "").strip().lower()
    if not raw:
        return "unknown"
    normalized_chars: list[str] = []
    prev_sep = False
    for ch in raw:
        if ch.isalnum():
            normalized_chars.append(ch)
            prev_sep = False
            continue
        if not prev_sep:
            normalized_chars.append("_")
            prev_sep = True
    out = "".join(normalized_chars).strip("_")
    return out or "unknown"


def is_internal_tool_name(tool_name: Any) -> bool:
    """Hawk AI's own plumbing (``monitoring_signal_ingest``, the extension, localhost), not an AI app."""

    return tool_key_for_name(str(tool_name or "")) in INTERNAL_TOOL_KEYS


def _host_like(value: Any) -> bool:
    text = str(value or "").strip()
    return "." in text and " " not in text


@lru_cache(maxsize=4096)
def _catalog_entry_id_for_name(tool_name: str) -> str | None:
    key = tool_key_for_name(tool_name)
    if catalog_entry(key) is not None:
        return key
    if _host_like(tool_name):
        host = _normalize_host(tool_name)
        if host and host not in LOCAL_HOSTS:
            verdict = classify_destination(host)
            if verdict.get("verdict") == "catalog_ai" and verdict.get("provider_id"):
                return str(verdict["provider_id"])
            return None
    entries = entries_for_name(tool_name)
    return entries[0].provider_id if len(entries) == 1 else None


def catalog_entry_for_name(tool_name: Any) -> ProviderCatalogObject | None:
    """The catalogue entry an observed name refers to: its provider id (``deepseek_chat``), a host the entry owns
    (``chat.deepseek.com``) or its product name or an alias (``DeepSeek Chat``). None outside the catalogue, for a
    shared host without AI evidence (``slack.com``) and for an ambiguous name (``OpenAI``)."""

    provider_id = _catalog_entry_id_for_name(str(tool_name or "").strip())
    return catalog_entry(provider_id) if provider_id else None


def discovery_key_for_name(tool_name: Any) -> str:
    """The key of an app's one discovery record: its catalogue entry's provider id when the name belongs to an entry,
    else the normalised name (``hr_acme_ai`` for an app outside the catalogue)."""

    entry = catalog_entry_for_name(tool_name)
    return entry.provider_id if entry is not None else tool_key_for_name(str(tool_name or ""))


def normalize_host_for_discovery(value: Any) -> str:
    """A host worth keeping on a record (an attribute the extension can enforce on), or ""."""

    if not _host_like(value):
        return ""
    host = _normalize_host(value)
    if not host or "." not in host or host in LOCAL_HOSTS or is_shared_host(host):
        return ""
    return host


def application_hosts(row: DiscoveryApplication) -> list[str]:
    """The hosts a record says its app was seen on: its domain, its observed domains and a host-shaped name."""

    metadata = row.metadata_json if isinstance(row.metadata_json, dict) else {}
    out: list[str] = []
    for value in [metadata.get("domain"), *(metadata.get("observed_domains") or []), row.tool_name]:
        host = normalize_host_for_discovery(value)
        if host and host not in out:
            out.append(host)
    return out


def add_observed_hosts(row: DiscoveryApplication, hosts: Iterable[str]) -> bool:
    metadata = dict(row.metadata_json or {})
    observed = [str(item) for item in (metadata.get("observed_domains") or []) if str(item).strip()]
    changed = False
    for value in hosts:
        host = normalize_host_for_discovery(value)
        if host and host not in observed:
            observed.append(host)
            changed = True
    if changed:
        metadata["observed_domains"] = observed[-50:]
        row.metadata_json = metadata
    return changed


def strictest_status(statuses: Iterable[str | None]) -> str:
    best = "discovered"
    for status in statuses:
        value = str(status or "").strip().lower()
        if STATUS_RANK.get(value, 0) > STATUS_RANK.get(best, 0):
            best = value
    return best


def discovery_group_key(row: DiscoveryApplication) -> str | None:
    """The app a record belongs to (its catalogue entry, else its own key); None for Hawk AI's own plumbing."""

    if row.tool_key in INTERNAL_TOOL_KEYS or is_internal_tool_name(row.tool_name):
        return None
    if catalog_entry(row.tool_key) is not None:
        return row.tool_key
    metadata = row.metadata_json if isinstance(row.metadata_json, dict) else {}
    provider_id = str(metadata.get("provider_id") or "")
    if provider_id and catalog_entry(provider_id) is not None:
        return provider_id
    for name in (row.tool_name, row.tool_key):
        entry = catalog_entry_for_name(name)
        if entry is not None:
            return entry.provider_id
    return row.tool_key


def _seen(row: DiscoveryApplication) -> datetime:
    return _to_utc(row.last_seen_at) or datetime.min.replace(tzinfo=timezone.utc)


@dataclass
class DiscoveryAppGroup:
    """One AI app as read: its catalogue record (``primary``) and the host records older releases stored beside it."""

    key: str
    primary: DiscoveryApplication
    members: list[DiscoveryApplication]

    @property
    def twins(self) -> list[DiscoveryApplication]:
        return [row for row in self.members if row is not self.primary]

    @property
    def status(self) -> str:
        return strictest_status(row.status for row in self.members)

    @property
    def hosts(self) -> list[str]:
        out: list[str] = []
        for row in self.members:
            for host in application_hosts(row):
                if host not in out:
                    out.append(host)
        return out

    @property
    def last_seen_at(self) -> datetime:
        return max(_seen(row) for row in self.members)

    @property
    def name(self) -> str:
        entry = catalog_entry(self.key)
        return entry.canonical_name if entry is not None else str(self.primary.tool_name or self.primary.tool_key or self.key)

    @property
    def vendor(self) -> str:
        known = next((str(row.vendor) for row in self.members if str(row.vendor or "").strip().lower() not in {"", "unknown"}), None)
        if known:
            return known
        entry = catalog_entry(self.key)
        return entry.vendor if entry is not None and entry.vendor else str(self.primary.vendor or "unknown")

    @property
    def risk_tier(self) -> str | None:
        tiers = [str(row.provisional_risk_tier or "").strip().upper() for row in self.members]
        tiers = [tier for tier in tiers if tier]
        return max(tiers, key=lambda tier: _TIER_RANK.get(tier, 0)) if tiers else None

    @property
    def decided(self) -> bool:
        return self.status in DECIDED_STATUSES


def group_discovery_applications(rows: Iterable[DiscoveryApplication]) -> list[DiscoveryAppGroup]:
    """The read-time merge: one group per app, Hawk AI's own plumbing left out. The primary record is the one keyed
    by the app's catalogue entry, else the one seen last."""

    by_key: dict[str, list[DiscoveryApplication]] = {}
    for row in rows:
        key = discovery_group_key(row)
        if key is not None:
            by_key.setdefault(key, []).append(row)
    groups = []
    for key, members in by_key.items():
        primary = next((row for row in members if row.tool_key == key), None) or max(members, key=_seen)
        groups.append(DiscoveryAppGroup(key=key, primary=primary, members=[primary, *[row for row in members if row is not primary]]))
    return groups


def tenant_discovery_app_groups(db: Session, *, tenant_id: str, ai_system_id: str | None = None) -> list[DiscoveryAppGroup]:
    """The tenant's AI apps as reports and dashboards count them: one per app, Hawk AI's own plumbing left out, the
    stricter decision of its records winning. With ``ai_system_id``, the apps any of whose records is linked to it."""

    rows = db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tenant_id)).all()
    groups = group_discovery_applications(rows)
    if ai_system_id:
        groups = [group for group in groups if any(row.ai_system_id == ai_system_id for row in group.members)]
    return groups


def discovery_application_group(db: Session, *, tenant_id: str, application: DiscoveryApplication) -> DiscoveryAppGroup:
    rows = db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tenant_id)).all()
    for group in group_discovery_applications(rows):
        if any(row.id == application.id for row in group.members):
            return group
    return DiscoveryAppGroup(key=application.tool_key, primary=application, members=[application])


def _rekey(row: DiscoveryApplication, key: str) -> None:
    """Make a host record its app's catalogue record: the catalogue key and name, the host kept as an attribute."""

    old_name = row.tool_name
    entry = catalog_entry(key)
    add_observed_hosts(row, [old_name])
    row.tool_key = key
    if entry is not None:
        row.tool_name = entry.canonical_name
        if str(row.vendor or "").strip().lower() in {"", "unknown"}:
            row.vendor = entry.vendor
    metadata = dict(row.metadata_json or {})
    metadata.update(catalog_metadata_for_key(key))
    row.metadata_json = metadata


def consolidate_discovery_application(
    db: Session,
    *,
    tenant_id: str,
    application: DiscoveryApplication,
    actor_user_id: str | None = None,
) -> DiscoveryApplication:
    """The write-time fix behind every decision: the app's records become one, keyed by its catalogue entry. Host
    records made by older releases are folded into it (their hosts, findings, owner, AI system and the stricter
    decision) and removed. Returns the record the decision applies to."""

    group = discovery_application_group(db, tenant_id=tenant_id, application=application)
    canonical = group.primary
    if canonical.tool_key != group.key:
        _rekey(canonical, group.key)
    elif catalog_entry(group.key) is not None:
        # The catalogue's domains go with the decision, so the extension applies it to every site of the app.
        canonical.metadata_json = {**(canonical.metadata_json or {}), **catalog_metadata_for_key(group.key)}
    twins = group.twins
    if not twins:
        db.flush()
        return canonical
    metadata = dict(canonical.metadata_json or {})
    finding_ids = [str(item) for item in metadata.get("finding_ids", []) if str(item).strip()]
    merged = list(metadata.get("merged_records") or [])
    status = strictest_status([canonical.status, *(row.status for row in twins)])
    for twin in twins:
        twin_meta = twin.metadata_json if isinstance(twin.metadata_json, dict) else {}
        for item in twin_meta.get("finding_ids") or []:
            if str(item).strip() and str(item) not in finding_ids:
                finding_ids.append(str(item))
        merged.append({"id": twin.id, "tool_key": twin.tool_key, "tool_name": twin.tool_name, "status": twin.status})
        canonical.first_seen_at = min(_to_utc(canonical.first_seen_at) or _seen(twin), _to_utc(twin.first_seen_at) or _seen(twin))
        canonical.last_seen_at = max(_seen(canonical), _seen(twin))
        canonical.owner_user_id = canonical.owner_user_id or twin.owner_user_id
        canonical.owner_department = canonical.owner_department or twin.owner_department
        if _TIER_RANK.get(str(twin.provisional_risk_tier or "").upper(), 0) > _TIER_RANK.get(str(canonical.provisional_risk_tier or "").upper(), 0):
            canonical.provisional_risk_tier = twin.provisional_risk_tier
        if twin.ai_system_id and not canonical.ai_system_id:
            canonical.ai_system_id = twin.ai_system_id
        if twin.ai_system_id:
            ai_system = db.scalar(select(AISystem).where(AISystem.id == twin.ai_system_id, AISystem.tenant_id == tenant_id))
            if ai_system is not None and (ai_system.metadata_json or {}).get("discovery_application_id") == twin.id:
                ai_meta = dict(ai_system.metadata_json or {})
                ai_meta["discovery_application_id"] = canonical.id
                ai_meta["discovery_tool_key"] = canonical.tool_key
                ai_system.metadata_json = ai_meta
    metadata["finding_ids"] = finding_ids[-100:]
    metadata["merged_records"] = merged[-50:]
    canonical.metadata_json = metadata
    add_observed_hosts(canonical, [host for twin in twins for host in application_hosts(twin)])
    canonical.status = status
    for twin in twins:
        db.delete(twin)
    db.flush()
    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human" if actor_user_id else "system",
        action="discovery.application.merged",
        resource_type="discovery_application",
        resource_id=canonical.id,
        payload={"tool_key": canonical.tool_key, "merged": [{"id": item["id"], "tool_key": item["tool_key"]} for item in merged[-len(twins):]], "status": status},
    )
    return canonical


def resolve_discovery_application(db: Session, *, tenant_id: str, application_id: str) -> DiscoveryApplication | None:
    """A record by id, or the catalogue record a host record was merged into (old links keep working)."""

    row = get_discovery_application(db, tenant_id=tenant_id, application_id=application_id)
    if row is not None or not application_id:
        return row
    for candidate in db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tenant_id)).all():
        merged = (candidate.metadata_json or {}).get("merged_records") if isinstance(candidate.metadata_json, dict) else None
        if any(isinstance(item, dict) and item.get("id") == application_id for item in merged or []):
            return candidate
    return None


def find_discovery_application(db: Session, *, tenant_id: str, name: str) -> DiscoveryApplication | None:
    """The record of the app a name (host, product name or key) refers to: its catalogue record, else a record made
    under that very name by an older release."""

    if not str(name or "").strip():
        return None
    for key in dict.fromkeys([discovery_key_for_name(name), tool_key_for_name(name)]):
        row = db.scalar(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tenant_id, DiscoveryApplication.tool_key == key))
        if row is not None:
            return row
    return None


def _infer_vendor(tool_name: str) -> str:
    lower = str(tool_name or "").strip().lower()
    mapping = [
        ("openai", "OpenAI"),
        ("anthropic", "Anthropic"),
        ("claude", "Anthropic"),
        ("gemini", "Google"),
        ("google", "Google"),
        ("microsoft", "Microsoft"),
        ("copilot", "Microsoft"),
        ("aws", "AWS"),
        ("azure", "Microsoft"),
        ("jira", "Atlassian"),
        ("servicenow", "ServiceNow"),
    ]
    for token, vendor in mapping:
        if token in lower:
            return vendor
    return "Unknown"


def _normalize_risk_tier(value: str | None) -> str | None:
    normalized = str(value or "").strip().upper()
    if not normalized:
        return None
    if normalized not in RISK_TIERS:
        return None
    return normalized


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def catalog_metadata_for_key(tool_key: str) -> dict[str, Any]:
    """Network-discovered applications are named after their catalogue entry (``openai_chatgpt``). Carry the
    entry's AI-only domains so that approving or blocking the application reaches the browser extension."""
    entry = catalog_entry(tool_key)
    if entry is None:
        return {}
    return {
        "provider_id": entry.provider_id,
        "display_name": entry.canonical_name,
        "catalog_vendor": entry.vendor,
        "catalog_category": entry.category,
        "catalog_domains": entry_ai_domains(entry),
    }


def _normalize_host(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    raw = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0].strip(".")
    return raw[4:] if raw.startswith("www.") else raw


def record_discovery_application_domains(
    db: Session,
    *,
    tenant_id: str,
    tool_name: str,
    domains: list[str],
) -> DiscoveryApplication | None:
    """Remember the AI domains an application was observed on (DNS, proxy, browser), so a block or approval of
    that application is enforceable in the browser. Shared hosts (slack.com, notion.so ...) are never recorded:
    blocking an AI feature must not block the whole collaboration suite."""
    if is_internal_tool_name(tool_name):
        return None
    app, _key = catalog_record_for_name(db, tenant_id=tenant_id, tool_name=tool_name)
    if app is None:
        return None
    if add_observed_hosts(app, domains):
        db.flush()
    return app


def get_discovery_application(
    db: Session,
    *,
    tenant_id: str,
    application_id: str,
) -> DiscoveryApplication | None:
    return db.scalar(
        select(DiscoveryApplication).where(
            DiscoveryApplication.id == application_id,
            DiscoveryApplication.tenant_id == tenant_id,
        )
    )


def get_discovery_application_by_tool(
    db: Session,
    *,
    tenant_id: str,
    tool_name: str,
) -> DiscoveryApplication | None:
    return find_discovery_application(db, tenant_id=tenant_id, name=tool_name)


def catalog_record_for_name(db: Session, *, tenant_id: str, tool_name: str) -> tuple[DiscoveryApplication | None, str]:
    """The write-time lookup: the app's catalogue record and its key. When only a record an older release made under
    this very name (``chat_deepseek_com``) exists, it becomes the catalogue record (same id and decision; the host is
    kept as an attribute), so ingestion never adds a second record for the app."""

    key = discovery_key_for_name(tool_name)
    app = db.scalar(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tenant_id, DiscoveryApplication.tool_key == key))
    legacy_key = tool_key_for_name(tool_name)
    if app is None and legacy_key != key:
        app = db.scalar(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tenant_id, DiscoveryApplication.tool_key == legacy_key))
        if app is not None:
            _rekey(app, key)
            db.flush()
    return app, key


def touch_discovery_application_from_finding(db: Session, *, finding: Finding) -> DiscoveryApplication | None:
    """Record the app a finding names, on its one discovery record; None for Hawk AI's own plumbing."""

    tool_name = str(finding.ai_tool or "").strip() or "unknown"
    if is_internal_tool_name(tool_name):
        return None
    entry = catalog_entry_for_name(tool_name)
    display_name = entry.canonical_name if entry is not None else tool_name
    observed_host = normalize_host_for_discovery(tool_name)
    now = datetime.now(timezone.utc)
    app, key = catalog_record_for_name(db, tenant_id=finding.tenant_id, tool_name=tool_name)

    catalog_metadata = catalog_metadata_for_key(key)
    if app is None:
        app = DiscoveryApplication(
            tenant_id=finding.tenant_id,
            tool_key=key,
            tool_name=display_name,
            vendor=str(catalog_metadata.get("catalog_vendor") or "") or _infer_vendor(tool_name),
            # Undecided until an admin decides. Older releases filed the app of a non-shadow finding as "monitoring"
            # (the Warn decision) and set any app that was not approved or blocked back to "discovered" on the next
            # shadow finding, which also reset apps an admin had chosen to warn on.
            status="discovered",
            owner_user_id=finding.user_id,
            owner_department=finding.department,
            provisional_risk_tier=_normalize_risk_tier(finding.data_classification),
            ai_system_id=finding.ai_system_id,
            first_seen_at=finding.first_seen_at or now,
            last_seen_at=finding.last_seen_at or now,
            metadata_json={
                "source": "finding",
                "finding_ids": [finding.finding_id],
                **catalog_metadata,
                **({"observed_domains": [observed_host]} if observed_host else {}),
            },
        )
        db.add(app)
        db.flush()
        from app.services.ai_discovery.service import _audit_first_seen

        _audit_first_seen(db, app, host=observed_host, source="finding")
        return app

    app.tool_name = display_name
    if observed_host:
        add_observed_hosts(app, [observed_host])
    if catalog_metadata and str(app.vendor or "").strip().lower() in {"", "unknown"}:
        app.vendor = str(catalog_metadata.get("catalog_vendor") or "") or app.vendor
    app.vendor = app.vendor or _infer_vendor(tool_name)
    # The status is the admin's decision ("discovered" while there is none). New evidence never changes it: it only
    # updates when and where the app was seen, who uses it and which findings name it.

    if finding.user_id and not app.owner_user_id:
        app.owner_user_id = finding.user_id
    if finding.department and not app.owner_department:
        app.owner_department = finding.department
    if finding.ai_system_id and not app.ai_system_id:
        app.ai_system_id = finding.ai_system_id
    current_seen = _to_utc(app.last_seen_at) or now
    incoming_seen = _to_utc(finding.last_seen_at) or _to_utc(finding.updated_at) or now
    app.last_seen_at = incoming_seen if incoming_seen >= current_seen else current_seen

    metadata = dict(app.metadata_json or {})
    finding_ids = [str(item) for item in metadata.get("finding_ids", []) if str(item).strip()]
    if finding.finding_id not in finding_ids:
        finding_ids.append(finding.finding_id)
    metadata["finding_ids"] = finding_ids[-100:]
    metadata.update(catalog_metadata)
    app.metadata_json = metadata
    db.flush()
    return app


def assign_discovery_application_owner(
    db: Session,
    *,
    tenant_id: str,
    application: DiscoveryApplication,
    owner_user_id: str | None,
    owner_department: str | None,
    actor_user_id: str | None,
) -> DiscoveryApplication:
    if owner_user_id:
        membership = db.scalar(
            select(UserTenantRole).where(
                UserTenantRole.tenant_id == tenant_id,
                UserTenantRole.user_id == owner_user_id,
            )
        )
        if membership is None:
            raise ValueError("owner_user_id not found in tenant")

    application = consolidate_discovery_application(db, tenant_id=tenant_id, application=application, actor_user_id=actor_user_id)
    application.owner_user_id = owner_user_id
    application.owner_department = owner_department

    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="discovery.application.assign_owner",
        resource_type="discovery_application",
        resource_id=application.id,
        payload={
            "owner_user_id": owner_user_id,
            "owner_department": owner_department,
        },
    )
    create_evidence_node(
        db,
        tenant_id=tenant_id,
        node_type="discovery_transition",
        signal_type="discovery.application.owner_assigned",
        label=f"Owner assigned for discovery application {application.tool_name}",
        payload={
            "application_id": application.id,
            "owner_user_id": owner_user_id,
            "owner_department": owner_department,
        },
    )
    db.flush()
    return application


def promote_discovery_application(
    db: Session,
    *,
    tenant_id: str,
    application: DiscoveryApplication,
    action: str,
    provisional_risk_tier: str | None,
    actor_user_id: str | None,
) -> DiscoveryApplication:
    normalized_action = str(action or "").strip().lower()
    if normalized_action not in {"approve", "keep_monitoring"}:
        raise ValueError("action must be approve or keep_monitoring")

    application = consolidate_discovery_application(db, tenant_id=tenant_id, application=application, actor_user_id=actor_user_id)
    risk_tier = _normalize_risk_tier(provisional_risk_tier) or _normalize_risk_tier(application.provisional_risk_tier) or "MEDIUM"
    application.provisional_risk_tier = risk_tier

    if normalized_action == "keep_monitoring":
        application.status = "monitoring"
        write_audit_log(
            db,
            tenant_id=tenant_id,
            actor_user_id=actor_user_id,
            actor_type="human",
            action="discovery.application.keep_monitoring",
            resource_type="discovery_application",
            resource_id=application.id,
            payload={"provisional_risk_tier": risk_tier},
        )
        create_evidence_node(
            db,
            tenant_id=tenant_id,
            node_type="discovery_transition",
            signal_type="discovery.application.monitoring",
            label=f"Discovery application set to monitoring: {application.tool_name}",
            payload={"application_id": application.id, "provisional_risk_tier": risk_tier},
        )
        db.flush()
        return application

    ai_system = None
    if application.ai_system_id:
        ai_system = db.scalar(
            select(AISystem).where(
                AISystem.id == application.ai_system_id,
                AISystem.tenant_id == tenant_id,
            )
        )

    # The AI system is approved only through the approval workflow (app/services/ai_system_approval_service.py):
    # promoting the application registers it and asks for its approval, under its risk tier's policy.
    if ai_system is None:
        ai_system = AISystem(
            tenant_id=tenant_id,
            name=application.tool_name,
            description=f"Promoted from discovery application {application.id}",
            risk_tier=risk_tier,
            status="draft",
            metadata_json={
                "lifecycle_state": "PENDING_APPROVAL",
                "discovery_application_id": application.id,
                "discovery_tool_key": application.tool_key,
            },
        )
        db.add(ai_system)
        db.flush()
    else:
        ai_system.risk_tier = risk_tier
        metadata = dict(ai_system.metadata_json or {})
        metadata["discovery_application_id"] = application.id
        metadata["discovery_tool_key"] = application.tool_key
        ai_system.metadata_json = metadata

    application.ai_system_id = ai_system.id
    application.status = "approved"
    approval_request_id = _ask_for_ai_system_approval(
        db, tenant_id=tenant_id, ai_system=ai_system, application=application, actor_user_id=actor_user_id
    )

    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="discovery.application.promote",
        resource_type="discovery_application",
        resource_id=application.id,
        payload={
            "action": normalized_action,
            "ai_system_id": ai_system.id,
            "risk_tier": risk_tier,
            "approval_request_id": approval_request_id,
        },
    )
    create_evidence_node(
        db,
        tenant_id=tenant_id,
        node_type="discovery_transition",
        signal_type="discovery.application.promoted",
        label=f"Discovery application promoted: {application.tool_name}",
        payload={
            "application_id": application.id,
            "ai_system_id": ai_system.id,
            "risk_tier": risk_tier,
        },
    )

    schedule_for_high_risk_tier(
        db,
        tenant_id=tenant_id,
        ai_system_id=ai_system.id,
        risk_tier=risk_tier,
        actor_user_id=actor_user_id,
    )

    db.flush()
    return application


def _ask_for_ai_system_approval(
    db: Session,
    *,
    tenant_id: str,
    ai_system: AISystem,
    application: DiscoveryApplication,
    actor_user_id: str | None,
) -> str | None:
    """The approval request for a promoted application's AI system: the one waiting already, or a new one in the
    promoter's name. None when the system is approved already, cannot be approved (its tier), or nobody signed in
    promoted it."""

    from app.services import ai_system_approval_service as approvals
    from app.services.governance_resolution import ai_system_is_approved

    if ai_system_is_approved(ai_system):
        return None
    pending = approvals.pending_request_for(db, tenant_id, ai_system.id)
    if pending is not None:
        return pending.id
    if not actor_user_id:
        return None
    try:
        request = approvals.request_approval(
            db,
            tenant_id=tenant_id,
            ai_system_id=ai_system.id,
            actor_user_id=actor_user_id,
            reason=f"Promoted from discovery: {application.tool_name}",
            origin="discovery_promotion",
        )
    except approvals.ApprovalWorkflowError:
        return None
    return request.id


def block_discovery_application(
    db: Session,
    *,
    tenant_id: str,
    application: DiscoveryApplication,
    reason: str | None,
    actor_user_id: str | None,
) -> DiscoveryApplication:
    application = consolidate_discovery_application(db, tenant_id=tenant_id, application=application, actor_user_id=actor_user_id)
    application.status = "blocked"
    if application.ai_system_id:
        ai_system = db.scalar(
            select(AISystem).where(
                AISystem.id == application.ai_system_id,
                AISystem.tenant_id == tenant_id,
            )
        )
        if ai_system is not None:
            ai_system.status = "prohibited"
            metadata = dict(ai_system.metadata_json or {})
            metadata["governance_state"] = "BLOCKED"
            metadata["lifecycle_state"] = "PROHIBITED"
            metadata["discovery_application_id"] = application.id
            ai_system.metadata_json = metadata

    write_audit_log(
        db,
        tenant_id=tenant_id,
        actor_user_id=actor_user_id,
        actor_type="human",
        action="discovery.application.block",
        resource_type="discovery_application",
        resource_id=application.id,
        payload={"reason": reason},
    )
    create_evidence_node(
        db,
        tenant_id=tenant_id,
        node_type="discovery_transition",
        signal_type="discovery.application.blocked",
        label=f"Discovery application blocked: {application.tool_name}",
        payload={"application_id": application.id, "reason": reason},
    )
    db.flush()
    return application
