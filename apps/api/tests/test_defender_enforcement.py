"""Microsoft Defender: Hawk AI's blocks sent as custom indicators, and the devices Defender sees without Hawk AI
(HK-00.03.72).

Against the same local Defender for Endpoint server as test_connector_vendor_e2e.py, which answers as
learn.microsoft.com documents (December 2026): POST /api/indicators/import ({"Indicators": [...]}, at most 500, one
{"id", "indicator", "isFailed", "failureReason"} per indicator), POST /api/indicators/BatchDelete ({"IndicatorIds"},
204, or 404 when one id is gone), DELETE /api/indicators/{id}; all with Ti.ReadWrite.All.
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from test_connector_vendor_e2e import (  # noqa: F401 - the fixtures are used by name
    Vendors,
    _bootstrap_defender,
    _pull,
    _set_config,
    env,
    vendors,
)

from app.db.models.activity_audit import DeploymentEndpoint
from app.db.models.app_protection import TenantAppProtectionPolicy
from app.db.models.audit import AuditLog
from app.db.models.defender_indicator import DefenderIndicator
from app.db.models.monitoring import Connector, ConnectorItem
from app.db.models.shadow_ai import ShadowAIEntity, ShadowAISignal
from app.services import defender_indicator_service as dis
from app.services.defender_coverage_service import coverage, coverage_csv, normalize_hostname

MDE_ROLES = {"Machine.Read.All", "Software.Read.All", "Vulnerability.Read.All", "Alert.Read.All", "AdvancedQuery.Read.All", "Ti.ReadWrite.All"}


def _block(env: dict, *apps: str, access: str = "blocked") -> None:
    with env["SessionLocal"]() as db:
        for app in apps:
            row = db.get(TenantAppProtectionPolicy, (env["tenant_id"], app))
            if row is None:
                db.add(TenantAppProtectionPolicy(tenant_id=env["tenant_id"], app_key=app, access=access))
            else:
                row.access = access
        db.commit()


def _unblock(env: dict, app: str) -> None:
    with env["SessionLocal"]() as db:
        db.delete(db.get(TenantAppProtectionPolicy, (env["tenant_id"], app)))
        db.commit()


def _shadow(env: dict, name: str, domain: str, status: str = "unapproved") -> None:
    with env["SessionLocal"]() as db:
        entity = ShadowAIEntity(tenant_id=env["tenant_id"], canonical_name=name, approved_status=status)
        db.add(entity)
        db.flush()
        db.add(ShadowAISignal(tenant_id=env["tenant_id"], shadow_ai_entity_id=entity.id, source_surface="browser", source_event_id=f"e-{name}", domain=domain))
        db.commit()


def _enable(env: dict, connector_id: str, **settings: Any) -> dict:
    response = env["client"].put(f"/monitoring/connectors/{connector_id}/defender/indicators/settings", headers=env["headers"], json={"enabled": True, **settings})
    assert response.status_code == 200, response.text
    return response.json()


def _preview(env: dict, connector_id: str) -> dict:
    response = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/indicators/preview", headers=env["headers"])
    assert response.status_code == 200, response.text
    return response.json()


def _sync(env: dict, connector_id: str, plan: str | None = None) -> dict:
    response = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/indicators/sync", headers=env["headers"], json={"approved_plan": plan})
    assert response.status_code == 200, response.text
    return response.json()


def _ledger(env: dict, connector_id: str) -> dict[str, DefenderIndicator]:
    with env["SessionLocal"]() as db:
        rows = db.scalars(select(DefenderIndicator).where(DefenderIndicator.connector_id == connector_id)).all()
        for row in rows:
            db.expunge(row)
        return {row.indicator_value: row for row in rows}


# ── Opt-in, preview, first sync ──────────────────────────────────────────────────────────────────────────────────


def test_sending_blocks_to_defender_is_off_by_default_and_a_pull_sends_nothing(env, vendors) -> None:
    vendors.mde_roles = set(MDE_ROLES)
    _block(env, "chatgpt")
    connector_id = _bootstrap_defender(env, vendors)
    card = _pull(env, connector_id)
    assert card["last_pull_status"] == "success", card["last_pull_message"]
    assert not vendors.mde_import_batches and not [r for r in vendors.requests if "/api/indicators" in r[2]]

    view = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/indicators", headers=env["headers"]).json()
    assert view["settings"]["enabled"] is False and view["settings"]["expiry_days"] == 30 and view["settings"]["audit"] is False
    assert view["permission"] == "Ti.ReadWrite.All" and view["total"] == 0
    # The permission is in the one list, optional, with its status.
    perms = {row["permission"]: row for row in card["defender_status"]["permissions"]}
    assert perms["Ti.ReadWrite.All"]["required"] is False and perms["Ti.ReadWrite.All"]["granted"] is True
    catalog = env["client"].get("/monitoring/connectors/providers", headers=env["headers"]).json()["items"]
    defender = next(row for row in catalog if row["provider_key"] == "microsoft_defender")
    listed = [(row["api"], row["permission"], row["required"]) for row in defender["permissions"]]
    assert listed.count(("WindowsDefenderATP", "Ti.ReadWrite.All", False)) == 1

    # A manual sync while off is refused, in words.
    refused = env["client"].post(f"/monitoring/connectors/{connector_id}/defender/indicators/sync", headers=env["headers"], json={})
    assert refused.status_code == 409 and "off" in refused.json()["detail"]


def test_first_sync_waits_for_the_preview_then_sends_block_warn_and_audit(env, vendors) -> None:
    vendors.mde_roles = set(MDE_ROLES)
    _block(env, "chatgpt", "deepseek")
    # Personal accounts blocked in Hawk AI (company accounts only): Audit in Defender, when Audit is on.
    with env["SessionLocal"]() as db:
        from app.db.models.account_identity import TenantAccountPolicy

        db.add(TenantAccountPolicy(tenant_id=env["tenant_id"], personal_account_actions={"claude": "block"}))
        db.commit()
    _shadow(env, "Jasper", "app.jasper.ai")
    _shadow(env, "Approved thing", "approved.example.ai", status="approved")
    _shadow(env, "ChatGPT", "chatgpt.com")  # also blocked: Block wins
    connector_id = _bootstrap_defender(env, vendors)
    _enable(env, connector_id, audit=True, device_groups=["Finance laptops"], generate_alert=True, expiry_days=14)

    # A pull with sending on but nothing approved: nothing sent, the card says a preview waits.
    _pull(env, connector_id)
    assert not vendors.mde_import_batches
    view = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/indicators", headers=env["headers"]).json()
    assert view["last_sync"]["status"] == "needs_preview" and "first sync" in view["last_sync"]["message"]

    preview = _preview(env, connector_id)
    assert preview["needs_approval"] is True
    added = {(row["value"], row["action"]) for row in preview["add"]}
    assert added == {
        ("chatgpt.com", "Block"), ("chat.openai.com", "Block"), ("chat.deepseek.com", "Block"),
        ("app.jasper.ai", "Warn"), ("claude.ai", "Audit"),
    }
    assert preview["counts"] == {"add": 5, "change": 0, "remove": 0, "renew": 0, "unchanged": 0}
    assert not vendors.mde_import_batches  # a preview sends nothing

    # Syncing with another plan's hash is still refused.
    assert _sync(env, connector_id, plan="0" * 32)["status"] == "needs_preview"
    result = _sync(env, connector_id, plan=preview["plan_hash"])
    assert result["status"] == "success", result
    assert result["counts"]["added"] == 5 and "5 added" in result["message"]
    assert len(vendors.mde_import_batches) == 1
    sent = {item["indicatorValue"]: item for item in vendors.mde_import_batches[0]}
    chatgpt = sent["chatgpt.com"]
    assert chatgpt["indicatorType"] == "DomainName" and chatgpt["action"] == "Block" and chatgpt["application"] == "Hawk AI"
    assert chatgpt["title"] == "Hawk AI: ChatGPT" and chatgpt["rbacGroupNames"] == ["Finance laptops"] and chatgpt["generateAlert"] is True
    expires = datetime.fromisoformat(chatgpt["expirationTime"].replace("Z", "+00:00"))
    assert timedelta(days=13) < expires - datetime.now(timezone.utc) <= timedelta(days=14)

    ledger = _ledger(env, connector_id)
    assert set(ledger) == set(sent) and all(row.defender_id and row.state == "active" for row in ledger.values())
    with env["SessionLocal"]() as db:
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "defender.indicators.synced")).all()
        assert [row.payload["status"] for row in audit][-1] == "success"
        settings_audit = db.scalars(select(AuditLog).where(AuditLog.action == "defender.indicators.settings")).all()
        assert settings_audit

    # Later pulls: within the threshold, synced without asking; nothing to change means nothing sent.
    _pull(env, connector_id)
    assert len(vendors.mde_import_batches) == 1
    view = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/indicators", headers=env["headers"]).json()
    assert view["last_sync"]["status"] == "success" and view["last_sync"]["automatic"] is True and view["active"] == {"Block": 3, "Warn": 1, "Audit": 1}


def test_a_lifted_decision_removes_only_hawk_ais_own_indicators(env, vendors) -> None:
    vendors.mde_roles = set(MDE_ROLES)
    vendors.mde_indicators["7"] = {"indicatorValue": "evil.example.com", "indicatorType": "DomainName", "action": "Block", "title": "made in the portal"}
    _block(env, "chatgpt", "grok")
    connector_id = _bootstrap_defender(env, vendors)
    _enable(env, connector_id)
    _sync(env, connector_id, plan=_preview(env, connector_id)["plan_hash"])
    grok_id = _ledger(env, connector_id)["grok.com"].defender_id

    _unblock(env, "grok")
    _block(env, "chatgpt", access="company_only")  # Block lifted to company-only; Audit is off: removed too
    preview = _preview(env, connector_id)
    assert {(r["value"], r["action"]) for r in preview["remove"]} == {("grok.com", "Block"), ("chatgpt.com", "Block"), ("chat.openai.com", "Block")}
    assert preview["needs_approval"] is False  # 3 changes, threshold 25
    result = _sync(env, connector_id)
    assert result["counts"]["removed"] == 3, result
    assert vendors.mde_batch_deletes and grok_id in vendors.mde_batch_deletes[-1]
    assert "7" not in vendors.mde_batch_deletes[-1] and "7" in vendors.mde_indicators  # the portal's own is untouched
    assert _ledger(env, connector_id) == {}


def test_a_changed_decision_updates_the_action_and_an_indicator_deleted_in_the_portal_is_still_removed(env, vendors) -> None:
    vendors.mde_roles = set(MDE_ROLES)
    _shadow(env, "Jasper", "app.jasper.ai")
    _block(env, "grok", "meta_ai")
    connector_id = _bootstrap_defender(env, vendors)
    _enable(env, connector_id)
    _sync(env, connector_id, plan=_preview(env, connector_id)["plan_hash"])
    assert _ledger(env, connector_id)["app.jasper.ai"].action == "Warn"

    _block(env, "app.jasper.ai")  # the shadow-AI site blocked outright: Warn becomes Block
    _unblock(env, "grok")
    _unblock(env, "meta_ai")
    vendors.mde_indicators.pop(_ledger(env, connector_id)["grok.com"].defender_id)  # someone deleted it in the portal
    preview = _preview(env, connector_id)
    assert [(r["value"], r["from"], r["action"]) for r in preview["change"]] == [("app.jasper.ai", "Warn", "Block")]
    result = _sync(env, connector_id)
    assert result["status"] == "success" and result["counts"]["changed"] == 1 and result["counts"]["removed"] == 2, result
    assert vendors.mde_single_deletes  # BatchDelete said 404: the rest removed one by one, the missing one counted gone
    assert set(_ledger(env, connector_id)) == {"app.jasper.ai"} and _ledger(env, connector_id)["app.jasper.ai"].action == "Block"


def test_more_changes_than_the_threshold_wait_for_a_new_preview(env, vendors) -> None:
    vendors.mde_roles = set(MDE_ROLES)
    _block(env, "chatgpt")
    connector_id = _bootstrap_defender(env, vendors)
    _enable(env, connector_id, preview_threshold=2)
    _sync(env, connector_id, plan=_preview(env, connector_id)["plan_hash"])
    _block(env, "claude", "gemini", "perplexity")
    batches = len(vendors.mde_import_batches)
    _pull(env, connector_id)
    assert len(vendors.mde_import_batches) == batches  # 3 > 2: not sent by the schedule
    view = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/indicators", headers=env["headers"]).json()
    assert view["last_sync"]["status"] == "needs_preview" and "3 changes" in view["last_sync"]["message"]
    assert view["last_sync"]["last_sync"]["status"] == "success"  # the last real sync is still shown
    preview = _preview(env, connector_id)
    assert preview["needs_approval"] is True and preview["counts"]["add"] == 3
    assert _sync(env, connector_id, plan=preview["plan_hash"])["counts"]["added"] == 3


def test_defender_refusing_one_indicator_keeps_the_others_and_says_why(env, vendors) -> None:
    vendors.mde_roles = set(MDE_ROLES)
    vendors.mde_refuse_values = {"chat.openai.com": "Indicator value is a Microsoft-owned domain"}
    _block(env, "chatgpt")
    connector_id = _bootstrap_defender(env, vendors)
    _enable(env, connector_id)
    result = _sync(env, connector_id, plan=_preview(env, connector_id)["plan_hash"])
    assert result["status"] == "partial" and result["counts"]["added"] == 1 and result["counts"]["failed"] == 1
    assert result["failures"] == [{"value": "chat.openai.com", "action": "Block", "reason": "Indicator value is a Microsoft-owned domain"}]
    ledger = _ledger(env, connector_id)
    assert ledger["chatgpt.com"].state == "active" and ledger["chat.openai.com"].state == "failed"
    assert "Microsoft-owned" in ledger["chat.openai.com"].failure_reason
    # Asked again next time; accepted once Defender takes it.
    vendors.mde_refuse_values = {}
    preview = _preview(env, connector_id)
    assert [r["value"] for r in preview["change"]] == ["chat.openai.com"]
    assert _sync(env, connector_id)["status"] == "success"


def test_without_ti_readwrite_the_sync_names_the_permission(env, vendors) -> None:
    vendors.mde_roles = MDE_ROLES - {"Ti.ReadWrite.All"}
    _block(env, "chatgpt")
    connector_id = _bootstrap_defender(env, vendors)
    _enable(env, connector_id)
    result = _sync(env, connector_id, plan=_preview(env, connector_id)["plan_hash"])
    assert result["status"] == "failed" and "Ti.ReadWrite.All" in result["message"], result
    assert _ledger(env, connector_id) == {}
    with env["SessionLocal"]() as db:
        row = db.scalars(select(AuditLog).where(AuditLog.action == "defender.indicators.synced")).all()[-1]
        assert row.payload["status"] == "failed"
    # Still the first sync: the next one needs a preview again.
    view = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/indicators", headers=env["headers"]).json()
    assert _preview(env, connector_id)["needs_approval"] is True and view["last_sync"]["synced_once"] is False


def test_indicators_go_to_the_us_government_defender_host(env, vendors) -> None:
    vendors.mde_roles = set(MDE_ROLES)
    _block(env, "deepseek")
    response = env["client"].post(
        "/monitoring/connectors/bootstrap/microsoft",
        headers=env["headers"],
        json={"name": "Defender (GCC High)", "provider_key": "microsoft_defender", "tenant_id": vendors.ms_tenant, "client_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "redirect_uri": "https://hawk.localhost:3443/integrations", "client_secret": vendors.ms_secret, "defender_cloud": "gcc_high"},
    )
    connector_id = response.json()["connector_id"]
    _enable(env, connector_id)
    assert _sync(env, connector_id, plan=_preview(env, connector_id)["plan_hash"])["status"] == "success"
    hosts = {host for method, host, path in vendors.requests if path.startswith("/api/indicators")}
    assert hosts == {"api-gov.securitycenter.microsoft.us"}


def test_settings_are_checked(env, vendors) -> None:
    connector_id = _bootstrap_defender(env, vendors)
    bad = env["client"].put(f"/monitoring/connectors/{connector_id}/defender/indicators/settings", headers=env["headers"], json={"expiry_days": 0})
    assert bad.status_code == 400 and "expiry_days" in bad.json()["detail"]
    unknown = env["client"].put(f"/monitoring/connectors/{connector_id}/defender/indicators/settings", headers=env["headers"], json={"action": "BlockAndRemediate"})
    assert unknown.status_code == 422
    other = env["client"].post("/monitoring/connectors", headers=env["headers"], json={"name": "x", "provider_key": "checkmarx", "connector_type": "checkmarx", "config": {}, "secrets": {}})
    if other.status_code == 200:
        assert env["client"].get(f"/monitoring/connectors/{other.json()['id']}/defender/indicators", headers=env["headers"]).status_code == 400


# ── The plan and batching, without a server ──────────────────────────────────────────────────────────────────────


def _row(value: str, action: str, *, days: int = 20, state: str = "active") -> DefenderIndicator:
    return DefenderIndicator(indicator_type="DomainName", indicator_value=value, action=action, defender_id=f"id-{value}", state=state, expires_at=datetime.now(timezone.utc) + timedelta(days=days))


def _want(value: str, action: str) -> dis.Desired:
    return dis.Desired("DomainName", value, action, value, value, "blocked_app")


def test_the_plan_adds_changes_renews_and_removes() -> None:
    now = datetime.now(timezone.utc)
    ledger = [_row("keep.ai", "Block"), _row("change.ai", "Warn"), _row("old.ai", "Block"), _row("soon.ai", "Block", days=5), _row("failed.ai", "Block", state="failed")]
    plan = dis.compute_plan([_want("keep.ai", "Block"), _want("change.ai", "Block"), _want("new.ai", "Warn"), _want("soon.ai", "Block"), _want("failed.ai", "Block")], ledger, now=now, expiry_days=30)
    assert [d.value for d in plan.add] == ["new.ai"]
    assert sorted(d.value for _, d in plan.change) == ["change.ai", "failed.ai"]
    assert [d.value for _, d in plan.renew] == ["soon.ai"]  # expires in 5 of 30 days: renewed, not counted as a change
    assert [r.indicator_value for r in plan.remove] == ["old.ai"]
    assert plan.keep == 1 and plan.changes == 4


def test_sites_are_cleaned_and_too_wide_ones_never_sent() -> None:
    assert dis._indicator_for("https://Chat.OpenAI.com/") == ("DomainName", "chat.openai.com")
    assert dis._indicator_for("*.jasper.ai") == ("DomainName", "jasper.ai")
    assert dis._indicator_for("https://example.ai/app/chat") == ("Url", "https://example.ai/app/chat")
    assert dis._indicator_for("google.com") is None and dis._indicator_for("not a domain") is None and dis._indicator_for("10.0.0.1") is None


class _FakeClient:
    def __init__(self) -> None:
        self.batches: list[int] = []

    def post(self, path: str, body: Any, *, part: str, allow_empty: bool = False) -> Any:
        assert path == "/api/indicators/import" and part == "indicators"
        items = body["Indicators"]
        assert len(items) <= 500
        self.batches.append(len(items))
        return {"value": [{"id": f"x{i}", "indicator": item["indicatorValue"], "isFailed": False} for i, item in enumerate(items)]}


def test_imports_go_in_batches_of_500() -> None:
    client = _FakeClient()
    items = [(_want(f"site{i}.ai", "Block"), {"indicatorValue": f"site{i}.ai"}) for i in range(1201)]
    results = dis._import(client, items)
    assert client.batches == [500, 500, 201] and len(results) == 1201 and not any(r["failed"] for r in results.values())


def test_an_indicator_defender_did_not_answer_for_is_a_failure() -> None:
    class Silent(_FakeClient):
        def post(self, path: str, body: Any, *, part: str, allow_empty: bool = False) -> Any:
            return {"value": []}

    results = dis._import(Silent(), [(_want("a.ai", "Block"), {"indicatorValue": "a.ai"})])
    assert results["a.ai"]["failed"] is True and "did not answer" in results["a.ai"]["reason"]


def test_no_more_than_the_tenant_limit_is_asked_for(env, monkeypatch) -> None:
    monkeypatch.setattr(dis, "TENANT_INDICATOR_LIMIT", 3)
    _block(env, "chatgpt", "claude", "gemini")
    with env["SessionLocal"]() as db:
        desired, notes = dis.desired_indicators(db, tenant_id=env["tenant_id"], settings=dis.indicator_settings({}))
    assert len(desired) == 3 and any("at most 3" in note for note in notes)


# ── Coverage ─────────────────────────────────────────────────────────────────────────────────────────────────────


def _devices(env: dict, connector_id: str, now: datetime) -> None:
    """Defender's devices as a pull stores them, seen at times relative to now."""

    rows = [
        ("m-a", "LAPTOP-A.contoso.com", "Windows11", 1, "Active", "Onboarded", "11111111-0000-0000-0000-00000000000a"),
        ("m-b", "laptop-b.contoso.com", "Windows10", 2, "Active", "Onboarded", ""),
        ("m-c", "mac-c.contoso.com", "macOS", 3, "Active", "Onboarded", ""),
        ("m-d", "laptop-d.contoso.com", "Windows11", 45, "Inactive", "Onboarded", ""),  # stale: left out
        ("m-e", "srv-e.contoso.com", "WindowsServer2022", 1, "Active", "Onboarded", ""),  # a server
        ("m-f", "ubuntu-f", "Linux", 1, "Active", "Onboarded", ""),  # not Windows or macOS
        ("m-g", "=cmd|calc", "Windows11", 1, "Active", "Onboarded", ""),  # a name a spreadsheet would run
        ("m-h", "laptop-h", "Windows11", 1, "Active", "CanBeOnboarded", ""),  # not onboarded
    ]
    with env["SessionLocal"]() as db:
        for ext, name, platform, age, health, onboarding, aad in rows:
            seen = (now - timedelta(days=age)).strftime("%Y-%m-%dT%H:%M:%SZ")
            db.add(
                ConnectorItem(
                    tenant_id=env["tenant_id"], connector_id=connector_id, item_type="device", external_id=ext, title=name, severity="info",
                    status=health, category=platform, first_seen_at=now, last_seen_at=now,
                    details={"id": ext, "computerDnsName": name, "osPlatform": platform, "lastSeen": seen, "healthStatus": health, "onboardingStatus": onboarding, "aadDeviceId": aad or None, "rbacGroupName": "Finance"},
                )
            )
        # Hawk AI: device A by its Entra id under another name, B by host name, a revoked one for C.
        db.add(DeploymentEndpoint(endpoint_id="ep-a", tenant_id=env["tenant_id"], hostname="renamed-a", last_seen_at=now, metadata_json={"entra_device_id": "11111111-0000-0000-0000-00000000000A"}))
        db.add(DeploymentEndpoint(endpoint_id="ep-b", tenant_id=env["tenant_id"], hostname="LAPTOP-B", last_seen_at=now - timedelta(days=3), metadata_json={}))
        db.add(DeploymentEndpoint(endpoint_id="ep-c", tenant_id=env["tenant_id"], hostname="mac-c", last_seen_at=now, status="revoked", metadata_json={}))
        db.add(DeploymentEndpoint(endpoint_id="ep-e", tenant_id=env["tenant_id"], hostname="srv-e", last_seen_at=now - timedelta(days=60), metadata_json={}))
        db.commit()


def test_coverage_matches_by_entra_id_then_host_name_and_leaves_out_stale_devices(env, vendors) -> None:
    connector_id = _bootstrap_defender(env, vendors)
    now = datetime.now(timezone.utc)
    _devices(env, connector_id, now)
    body = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/coverage", headers=env["headers"]).json()
    # Active Windows/macOS, onboarded, not servers: A, B, C, G.
    assert body["active"] == 4 and body["covered"] == 2 and body["percent"] == 50.0
    assert body["summary"] == "2 of 4 active Defender devices have Hawk AI (50%)."
    assert body["matched_by"] == {"entra_device_id": 1, "hostname": 1}
    assert sorted(d["name"] for d in body["devices"]) == ["=cmd|calc", "mac-c.contoso.com"]
    assert body["by_platform"] == {"windows": {"active": 3, "covered": 2}, "macos": {"active": 1, "covered": 0}}

    with_servers = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/coverage?include_servers=true", headers=env["headers"]).json()
    assert with_servers["active"] == 5 and "srv-e.contoso.com" in {d["name"] for d in with_servers["devices"]}  # its Hawk AI device is 60 days old
    mac = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/coverage?platform=macos", headers=env["headers"]).json()
    assert [d["name"] for d in mac["devices"]] == ["mac-c.contoso.com"] and mac["missing"] == 2

    response = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/coverage?format=csv", headers=env["headers"])
    assert response.status_code == 200 and response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0][:3] == ["Device", "Platform", "OS version"] and len(rows) == 3
    assert "'=cmd|calc" in {row[0] for row in rows}  # kept as text, never run as a formula

    rollout = env["client"].get("/monitoring/defender/coverage", headers=env["headers"]).json()["coverage"]
    assert rollout["connector_id"] == connector_id and rollout["covered"] == 2 and rollout["devices"] == []


def test_coverage_without_devices_says_so_and_host_names_are_compared_by_their_first_label(env, vendors) -> None:
    connector_id = _bootstrap_defender(env, vendors)
    body = env["client"].get(f"/monitoring/connectors/{connector_id}/defender/coverage", headers=env["headers"]).json()
    assert body["active"] == 0 and body["percent"] is None and "No active Windows or macOS devices" in body["summary"]
    assert env["client"].get("/monitoring/defender/coverage", headers=env["headers"]).json() == {"coverage": None}
    assert normalize_hostname("LAPTOP-7.contoso.com") == normalize_hostname("laptop-7") == "laptop-7"
    assert normalize_hostname("CONTOSO\\Laptop-7") == "laptop-7"


def test_the_extension_reports_an_entra_device_id_only_when_it_is_one() -> None:
    from app.services.extension_device_service import normalize_facts

    assert normalize_facts({"entra_device_id": "{1111AAAA-0000-0000-0000-00000000000A}"})["entra_device_id"] == "1111aaaa-0000-0000-0000-00000000000a"
    assert normalize_facts({"entra_device_id": "not-a-guid"})["entra_device_id"] is None
    assert normalize_facts({})["entra_device_id"] is None
