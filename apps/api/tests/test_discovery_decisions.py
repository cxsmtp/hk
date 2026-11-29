"""New evidence never resets a decision an admin made on an AI app, and reports count one app per app.

An app an admin approved, warned on (``monitoring``) or blocked keeps that decision when a new finding, a runtime
event or a DNS/proxy hit names it: evidence only updates when and where the app was seen. QuickScan's Shadow AI check
therefore still counts it as decided. The executive report, the AI discovery panel and the HMAIR compatibility view
count apps the way the Discovery list does (discovery_service.group_discovery_applications): a host record an older
release kept beside the app's catalogue record is the same app, and Hawk AI's own plumbing is no app.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.models.discovery import DiscoveryApplication
from app.db.models.finding import Finding
from app.db.models.tenant import Tenant
from app.db.session import Base
from app.services import discovery_service as ds
from app.services.ai_discovery.service import _touch_discovery_application, build_discovery_panel_state
from app.services.executive_report_service import build_executive_report
from app.services.hmair.compatibility_projection import build_hmair_compatibility_summary
from app.services.quickscan_service import ScanContext, check_shadow_apps

NOW = dt.datetime.now(dt.timezone.utc)
EARLIER = NOW - dt.timedelta(days=3)


@pytest.fixture()
def db(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'decisions.sqlite3'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def tenant(db) -> str:
    row = Tenant(name="Acme", slug=f"acme-{uuid.uuid4().hex[:6]}", is_active=True)
    db.add(row)
    db.flush()
    return row.id


def finding(tenant_id: str, ai_tool: str, *, shadow: bool = True) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()), tenant_id=tenant_id, source_surface="browser", ai_tool=ai_tool, severity="high",
        finding_type="shadow_ai_discovered" if shadow else "sensitive_data_exposure",
        risk_category="shadow_ai" if shadow else "data_leakage", data_classification="HIGH", decision="allow",
        status="open", recommended_action="review", first_seen_at=NOW, last_seen_at=NOW, dedupe_key=str(uuid.uuid4()),
    )


def decided_app(db, tenant_id: str, status: str) -> DiscoveryApplication:
    row = DiscoveryApplication(
        tenant_id=tenant_id, tool_key="deepseek_chat", tool_name="DeepSeek", vendor="DeepSeek", status=status,
        provisional_risk_tier="HIGH", first_seen_at=EARLIER, last_seen_at=EARLIER,
        metadata_json={**ds.catalog_metadata_for_key("deepseek_chat"), "finding_ids": ["f-old"]},
    )
    db.add(row)
    db.commit()
    return row


@pytest.mark.parametrize("decision", ["monitoring", "approved", "blocked"])
def test_new_evidence_keeps_the_admins_decision(db, decision):
    tid = tenant(db)
    app = decided_app(db, tid, decision)

    # A shadow-AI finding and another finding (extension telemetry and network findings come in this way) ...
    ds.touch_discovery_application_from_finding(db, finding=finding(tid, "chat.deepseek.com"))
    ds.touch_discovery_application_from_finding(db, finding=finding(tid, "DeepSeek Chat", shadow=False))
    # ... a runtime event, and a DNS/proxy hit.
    _touch_discovery_application(db, tenant_id=tid, usage_event={"app_name": "chat.deepseek.com", "timestamp": NOW, "source_surface": "browser", "risk_level": "critical"})
    ds.record_discovery_application_domains(db, tenant_id=tid, tool_name="DeepSeek", domains=["platform.deepseek.com"])
    db.commit()

    rows = db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tid)).all()
    assert [(r.id, r.status) for r in rows] == [(app.id, decision)]
    row = rows[0]
    # The evidence still lands: last seen, findings and hosts.
    assert ds._to_utc(row.last_seen_at) > EARLIER
    assert len(row.metadata_json["finding_ids"]) == 3
    assert {"chat.deepseek.com", "platform.deepseek.com"} <= set(row.metadata_json["observed_domains"])

    check = check_shadow_apps(ScanContext(db, tid))
    assert check["evidence"]["apps"] == 1
    assert check["evidence"]["uncontrolled"] == 0
    assert check["status"] == "pass"


def test_evidence_creates_undecided_apps_only(db):
    """A record evidence creates is "discovered" whatever the finding (older releases filed a non-shadow finding's app
    as "monitoring", the Warn decision, so QuickScan counted it as decided although nobody had decided)."""

    tid = tenant(db)
    row = ds.touch_discovery_application_from_finding(db, finding=finding(tid, "chat.deepseek.com", shadow=False))
    db.commit()
    assert row.status == "discovered"
    check = check_shadow_apps(ScanContext(db, tid))
    assert check["evidence"]["uncontrolled"] == 1


def seed_duplicates(db, tenant_id: str, *, catalogue_status: str = "discovered", host_status: str = "monitoring") -> tuple[str, str]:
    catalogue = DiscoveryApplication(
        tenant_id=tenant_id, tool_key="deepseek_chat", tool_name="deepseek_chat", vendor="DeepSeek", status=catalogue_status,
        provisional_risk_tier="MEDIUM", metadata_json={"provider_id": "deepseek_chat"}, first_seen_at=EARLIER, last_seen_at=EARLIER,
    )
    host = DiscoveryApplication(
        tenant_id=tenant_id, tool_key="chat_deepseek_com", tool_name="chat.deepseek.com", vendor="Unknown", status=host_status,
        provisional_risk_tier="HIGH", metadata_json={}, first_seen_at=NOW, last_seen_at=NOW,
    )
    plumbing = DiscoveryApplication(
        tenant_id=tenant_id, tool_key="monitoring_signal_ingest", tool_name="monitoring_signal_ingest", vendor="Unknown",
        status="monitoring", metadata_json={"source": "finding"}, first_seen_at=NOW, last_seen_at=NOW,
    )
    db.add_all([catalogue, host, plumbing])
    db.commit()
    return catalogue.id, host.id


def test_the_executive_report_counts_one_app_and_no_plumbing(db):
    tid = tenant(db)
    seed_duplicates(db, tid)
    report = build_executive_report(db, tenant_id=tid, ai_system_id=None, period_start=EARLIER.isoformat(), period_end=NOW.isoformat(), findings=[], runtime_events=[])
    section = report["sections"]["shadow_ai_discovered"]
    assert section["discovery_applications_count"] == 1
    assert section["total_discovered"] == 1
    assert report["summary"]["shadow_ai_discovered_count"] == 1
    assert section["high_risk_count"] == 1
    assert section["top_shadow_apps"] == [
        {"name": "DeepSeek", "status": "monitoring", "risk_tier": "HIGH", "vendor": "DeepSeek", "last_seen": ds._to_utc(NOW).isoformat()}
    ]
    assert [row["name"] for row in report["sections"]["top_apps_tools"]] == ["DeepSeek"]


def test_the_executive_report_for_an_ai_system_counts_the_app_once(db):
    tid = tenant(db)
    catalogue_id, _host_id = seed_duplicates(db, tid)
    catalogue = db.get(DiscoveryApplication, catalogue_id)
    catalogue.ai_system_id = "sys-1"
    db.commit()
    report = build_executive_report(db, tenant_id=tid, ai_system_id="sys-1", period_start=EARLIER.isoformat(), period_end=NOW.isoformat(), findings=[], runtime_events=[])
    section = report["sections"]["shadow_ai_discovered"]
    assert section["discovery_applications_count"] == 1
    assert section["top_shadow_apps"][0]["status"] == "monitoring"
    other = build_executive_report(db, tenant_id=tid, ai_system_id="sys-2", period_start=EARLIER.isoformat(), period_end=NOW.isoformat(), findings=[], runtime_events=[])
    assert other["sections"]["shadow_ai_discovered"]["discovery_applications_count"] == 0


def test_hmair_counts_one_app_and_no_plumbing(db):
    tid = tenant(db)
    seed_duplicates(db, tid)
    summary = build_hmair_compatibility_summary(db, tenant_id=tid, generated_at=NOW)
    assert summary.discovery_applications.legacy_count == 1
    assert summary.discovery_applications.unmatched_legacy_count == 1


def test_the_discovery_panel_counts_one_app_with_the_stricter_decision(db):
    tid = tenant(db)
    seed_duplicates(db, tid, catalogue_status="discovered", host_status="blocked")
    panel = build_discovery_panel_state(db, tenant_id=tid)
    assert panel["blocked_apps"] == 1
    assert panel["shadow_ai_count"] == 0
    assert panel["approved_apps"] == 0
