"""Discovery keeps one record per AI app, keyed by its provider-catalogue entry (app/services/discovery_service.py).

The host the extension or DNS saw (chat.deepseek.com), the product name a connector reported (DeepSeek Chat) and the
provider id (deepseek_chat) are one app: one record, with the hosts as attributes. Hawk AI's own plumbing
(monitoring_signal_ingest) is never a record. Host records older releases stored beside the catalogue record are merged
when read and folded in when someone decides on the app, so a decision is one decision the extension applies to every
host of the app.
"""

from __future__ import annotations

import datetime as dt
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.security import get_password_hash
from app.db.models.audit import AuditLog
from app.db.models.discovery import DiscoveryApplication
from app.db.models.finding import Finding
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.db.session import Base, get_db
from app.main import app
from app.services import discovery_service as ds
from app.services.browser_extension_service import build_extension_policy_sync

PASSWORD = "Password123!"
NOW = dt.datetime.now(dt.timezone.utc)


@pytest.fixture()
def env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'discovery.sqlite3'}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = factory()
        try:
            yield db
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        yield {"client": client, "db": factory}
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def owner(env) -> dict:
    with env["db"]() as db:
        tenant = Tenant(name="Acme", slug="acme", is_active=True)
        db.add(tenant)
        db.flush()
        user = User(email="owner@acme.test", full_name="Owner", hashed_password=get_password_hash(PASSWORD), is_active=True)
        db.add(user)
        db.flush()
        db.add(UserTenantRole(user_id=user.id, tenant_id=tenant.id, role="owner"))
        db.commit()
        out = {"id": user.id, "tenant": tenant.id}
    tokens = env["client"].post("/auth/login", json={"email": "owner@acme.test", "password": PASSWORD}).json()
    out["h"] = {"Authorization": f"Bearer {tokens['access_token']}", "X-Tenant-ID": tokens["selected_tenant_id"]}
    return out


def finding(tenant_id: str, ai_tool: str) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()), tenant_id=tenant_id, source_surface="browser", ai_tool=ai_tool, severity="high",
        finding_type="shadow_ai_discovered", risk_category="shadow_ai", data_classification="HIGH", decision="allow",
        status="open", recommended_action="review", first_seen_at=NOW, last_seen_at=NOW, dedupe_key=str(uuid.uuid4()),
    )


def records(db, tenant_id: str) -> list[DiscoveryApplication]:
    return db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tenant_id).order_by(DiscoveryApplication.tool_key)).all()


def test_names_resolve_to_the_catalogue_entry():
    for name in ("chat.deepseek.com", "DeepSeek Chat", "deepseek_chat", "deepseek", "https://chat.deepseek.com/a/chat"):
        assert ds.discovery_key_for_name(name) == "deepseek_chat", name
    assert ds.discovery_key_for_name("chatgpt.com") == "openai_chatgpt"
    assert ds.discovery_key_for_name("api.openai.com") == "openai_api"
    # Outside the catalogue, and shared hosts without AI evidence, keep their own key.
    assert ds.discovery_key_for_name("hr.acme.ai") == "hr_acme_ai"
    assert ds.discovery_key_for_name("slack.com") == "slack_com"
    assert ds.is_internal_tool_name("monitoring_signal_ingest") and not ds.is_internal_tool_name("chat.deepseek.com")


def test_ingestion_stores_one_record_per_app_with_hosts_as_attributes(env):
    o = owner(env)
    tid = o["tenant"]
    with env["db"]() as db:
        for name in ("chat.deepseek.com", "DeepSeek Chat", "deepseek_chat", "cdn.deepseek.com"):
            ds.touch_discovery_application_from_finding(db, finding=finding(tid, name))
        # Hawk AI's own plumbing (a drift alert's finding) is no app.
        assert ds.touch_discovery_application_from_finding(db, finding=finding(tid, "monitoring_signal_ingest")) is None
        ds.record_discovery_application_domains(db, tenant_id=tid, tool_name="DeepSeek", domains=["platform.deepseek.com", "slack.com"])
        db.commit()
        rows = records(db, tid)
        assert [(r.tool_key, r.tool_name) for r in rows] == [("deepseek_chat", "DeepSeek")]
        meta = rows[0].metadata_json
        assert meta["provider_id"] == "deepseek_chat" and "deepseek.com" in meta["catalog_domains"]
        assert meta["observed_domains"] == ["chat.deepseek.com", "cdn.deepseek.com", "platform.deepseek.com"]
        assert len(meta["finding_ids"]) == 4


def test_ingestion_turns_an_old_host_record_into_the_catalogue_record(env):
    """A host record an older release made keeps its id and its decision; it becomes the app's catalogue record."""

    o = owner(env)
    tid = o["tenant"]
    with env["db"]() as db:
        legacy = DiscoveryApplication(tenant_id=tid, tool_key="chat_deepseek_com", tool_name="chat.deepseek.com", vendor="Unknown", status="blocked", metadata_json={}, last_seen_at=NOW)
        db.add(legacy)
        db.commit()
        legacy_id = legacy.id
        ds.touch_discovery_application_from_finding(db, finding=finding(tid, "chat.deepseek.com"))
        db.commit()
        rows = records(db, tid)
        assert [(r.id, r.tool_key, r.status, r.vendor) for r in rows] == [(legacy_id, "deepseek_chat", "blocked", "DeepSeek")]
        assert rows[0].metadata_json["observed_domains"] == ["chat.deepseek.com"]
        sync = build_extension_policy_sync(db, tenant_id=tid)
        assert {"chat.deepseek.com", "deepseek.com"} <= set(sync.blocked_domains)


def seed_legacy_pair(env, tid: str, *, canonical_status: str = "discovered", host_status: str = "discovered") -> tuple[str, str]:
    with env["db"]() as db:
        canonical = DiscoveryApplication(tenant_id=tid, tool_key="deepseek_chat", tool_name="deepseek_chat", vendor="DeepSeek", status=canonical_status, provisional_risk_tier="HIGH", metadata_json={"provider_id": "deepseek_chat", "finding_ids": ["f-1"]}, last_seen_at=NOW - dt.timedelta(days=2))
        host = DiscoveryApplication(tenant_id=tid, tool_key="chat_deepseek_com", tool_name="chat.deepseek.com", vendor="Unknown", status=host_status, provisional_risk_tier="CRITICAL", metadata_json={"finding_ids": ["f-2"], "devices": ["MKT-LAPTOP-007"]}, last_seen_at=NOW)
        plumbing = DiscoveryApplication(tenant_id=tid, tool_key="monitoring_signal_ingest", tool_name="monitoring_signal_ingest", vendor="Unknown", status="monitoring", metadata_json={"source": "finding"}, last_seen_at=NOW)
        db.add_all([canonical, host, plumbing])
        db.commit()
        return canonical.id, host.id


def test_the_discovery_list_shows_one_row_per_app_and_no_plumbing(env):
    o = owner(env)
    tid = o["tenant"]
    canonical_id, host_id = seed_legacy_pair(env, tid)
    with env["db"]() as db:
        db.add(finding(tid, "chat.deepseek.com"))
        db.add(finding(tid, "DeepSeek Chat"))
        db.commit()
    items = env["client"].get("/discovery/applications", headers=o["h"]).json()["items"]
    assert len(items) == 1
    row = items[0]
    assert row["id"] == canonical_id and row["tool_key"] == "deepseek_chat"
    assert row["hosts"] == ["chat.deepseek.com"] and row["merged_application_ids"] == [host_id]
    assert row["findings_total"] == 2 and row["status"] == "discovered"
    assert row["last_seen_at"].startswith(NOW.date().isoformat())
    # Reading changes nothing: the old host record is still there until someone decides.
    with env["db"]() as db:
        assert len(records(db, tid)) == 3
    # An old link to the host record opens the app.
    assert env["client"].get(f"/discovery/applications/{host_id}", headers=o["h"]).json()["id"] == canonical_id


def test_a_decision_on_either_record_applies_to_the_catalogue_record(env):
    o = owner(env)
    tid = o["tenant"]
    canonical_id, host_id = seed_legacy_pair(env, tid)
    response = env["client"].post(f"/discovery/applications/{host_id}/block", headers=o["h"], json={"reason": "not approved"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["id"] == canonical_id and body["status"] == "blocked" and body["merged_application_ids"] == []
    assert body["hosts"] == ["chat.deepseek.com"]
    with env["db"]() as db:
        rows = [r for r in records(db, tid) if r.tool_key != "monitoring_signal_ingest"]
        assert [(r.id, r.tool_key, r.status) for r in rows] == [(canonical_id, "deepseek_chat", "blocked")]
        meta = rows[0].metadata_json
        assert set(meta["finding_ids"]) == {"f-1", "f-2"} and meta["merged_records"][0]["id"] == host_id
        assert rows[0].provisional_risk_tier == "CRITICAL"
        assert db.scalar(select(AuditLog).where(AuditLog.tenant_id == tid, AuditLog.action == "discovery.application.merged")) is not None
        sync = build_extension_policy_sync(db, tenant_id=tid)
        assert {"chat.deepseek.com", "deepseek.com"} <= set(sync.blocked_domains)
    # The old link still answers, with the merged record.
    assert env["client"].get(f"/discovery/applications/{host_id}", headers=o["h"]).json()["id"] == canonical_id

    approved = env["client"].post(f"/discovery/applications/{canonical_id}/promote", headers=o["h"], json={"action": "approve"})
    assert approved.status_code == 200, approved.text
    with env["db"]() as db:
        sync = build_extension_policy_sync(db, tenant_id=tid)
        assert {"chat.deepseek.com", "deepseek.com"} <= set(sync.approved_domains)
        assert "chat.deepseek.com" not in sync.blocked_domains


def test_the_extension_never_splits_one_app_across_two_decisions(env):
    """Before the records are folded in, an approval on one and a stale block on the other used to put deepseek.com in
    the allowed list and chat.deepseek.com in the blocked one; the app's stricter decision now covers all its hosts."""

    o = owner(env)
    tid = o["tenant"]
    seed_legacy_pair(env, tid, canonical_status="approved", host_status="blocked")
    with env["db"]() as db:
        canonical = db.scalar(select(DiscoveryApplication).where(DiscoveryApplication.tool_key == "deepseek_chat"))
        canonical.metadata_json = {**canonical.metadata_json, **ds.catalog_metadata_for_key("deepseek_chat")}
        db.commit()
        sync = build_extension_policy_sync(db, tenant_id=tid)
        assert "deepseek.com" in sync.blocked_domains and "chat.deepseek.com" in sync.blocked_domains
        assert "deepseek.com" not in sync.approved_domains and "chat.deepseek.com" not in sync.approved_domains
