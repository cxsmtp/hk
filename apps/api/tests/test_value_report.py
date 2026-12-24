"""The POV licence and the POV / value report (https://docs.cyquake.com/t/licence#pov-report).

- the licence's kind: "pov" with its window, or "production" (a licence without the field, every older one);
- the owner's generator: --type pov --pov-start;
- the licence gate: after the licence ends, sign-in, the session, the licence and the report stay open, nothing else;
- the report's numbers on seeded data, the value model's maths, success criteria and settings;
- snapshots: made by an administrator, daily during a POV and the final one when it ends (also while deactivated),
  frozen when a POV licence is replaced, never removed by the retention jobs;
- the exports: CSV datasheets, the printable HTML page and the PowerPoint deck, each audited.

Licences are signed with a keypair made for each test (trusted through HAWK_ACTIVATION_TEST_KEY under pytest only).
"""

from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.models.audit import AuditLog
from app.db.models.discovery import DiscoveryApplication
from app.db.models.finding import Finding
from app.db.models.runtime_intelligence import RuntimeEvent
from app.db.models.tenant import Tenant
from app.db.models.user import User
from app.db.models.value_report import ValueReportSnapshot
from app.db.session import Base
from app.services import activation_service
from app.services import pov_report_service as reports
from app.services import value_report_exports as exports
from app.services.activation_service import check_licence, licence_from_file

from test_activation_licence import (  # noqa: F401 - fixtures
    b64url,
    clock,
    env,
    installation_id,
    key,
    ms,
    owner_headers,
    public_key_of,
    sign_in,
    upload,
)
from test_licence_v3 import ALL, NOW, pem, tool, v3, v3_file  # noqa: F401 - fixtures


pytestmark = pytest.mark.real_licence

UTC = timezone.utc


# ---- The licence's kind -------------------------------------------------------------------------------------------


def test_a_licence_without_a_type_is_production_and_keeps_verifying(key):
    result = check_licence(v3(key, "HK-A"), now=0)
    assert result["valid"] is True
    assert result["licenceType"] == "production" and result["povStart"] is None and result["povEnd"] is None
    # A v2 licence, too.
    from test_activation_licence import make_licence

    old = check_licence(make_licence(key, "HK-A"), now=0)
    assert old["valid"] is True and old["licenceType"] == "production"


def test_a_pov_licence_carries_its_window(key):
    code = v3(key, "HK-A", licenceType="pov", povStart="2026-11-20T00:00:00.000Z", expires="2026-12-20T00:00:00.000Z")
    result = check_licence(code, now=ms("2026-12-01T00:00:00"))
    assert result["valid"] is True and result["licenceType"] == "pov"
    assert result["povStart"] == "2026-11-20T00:00:00.000Z" and result["povEnd"] == "2026-12-20T00:00:00.000Z"
    # Without povStart, the POV starts the day the licence was issued.
    assert check_licence(v3(key, "HK-A", licenceType="pov"), now=0)["povStart"] == "2026-11-01T00:00:00.000Z"
    store = activation_service.ActivationStore(None, keys=[public_key_of(key)])
    store.ensure_identity(ms("2026-11-21T00:00:00"))
    ours = store.installation_id
    pov = v3(key, ours, licenceType="pov", povStart="2026-11-20T00:00:00.000Z", expires="2026-12-20T00:00:00.000Z")
    store.record(store.check(pov, now=ms("2026-11-21T00:00:00")), "owner")
    product = store.product(ms("2026-12-01T00:00:00"))
    assert product["licenceType"] == "pov" and product["activation"]["licenceType"] == "pov"
    assert product["pov"] == {"start": "2026-11-20T00:00:00.000Z", "end": "2026-12-20T00:00:00.000Z", "daysLeft": 19, "ended": False}
    ended = store.product(ms("2026-12-21T00:00:00"))
    assert ended["active"] is False and ended["pov"]["ended"] is True and ended["pov"]["daysLeft"] == 0


def test_a_bad_type_or_window_is_not_valid(key):
    for payload in (
        {"licenceType": "trial"},
        {"licenceType": 1},
        {"licenceType": "pov", "povStart": "not a date"},
        {"licenceType": "pov", "povStart": "2028-01-01T00:00:00.000Z"},
    ):
        assert check_licence(v3(key, "HK-A", **payload), now=0)["valid"] is False, payload
    assert check_licence(v3(key, "HK-A", licenceType="PRODUCTION"), now=0)["licenceType"] == "production"


# ---- The generator ------------------------------------------------------------------------------------------------


def test_the_generator_makes_a_pov_licence(tool, pem, tmp_path):
    out = tmp_path / "pov.hawkai"
    printed = io.StringIO()
    args = ["--key", pem, "--installation-id", "HK-A", "--org", "Acme", "--users", "50", "--expires", "2027-01-31", "--out", str(out)]
    assert tool.run([*args, "--type", "pov", "--pov-start", "2027-01-01"], now=NOW, out=printed) == 0
    code, problem = licence_from_file(out.read_bytes(), out.name)
    assert problem == ""
    result = check_licence(code, now=ms("2027-01-10T00:00:00"))
    assert result["valid"] and result["licenceType"] == "pov"
    assert result["povStart"] == "2027-01-01T00:00:00.000Z" and result["povEnd"] == "2027-02-01T00:00:00.000Z"
    assert "Type:             POV (proof of value), 2027-01-01 to 2027-01-31" in printed.getvalue()
    assert json.loads(out.read_text())["licenceType"] == "pov"
    inspected = io.StringIO()
    assert tool.run(["--inspect", str(out)], now=NOW, out=inspected) == 0
    assert "POV (proof of value)" in inspected.getvalue()
    # The POV starts today by default; production is the default type, and is signed too.
    today = tmp_path / "today.hawkai"
    tool.run([*args[:-1], str(today), "--type", "pov"], now=NOW, out=io.StringIO())
    assert check_licence(licence_from_file(today.read_bytes(), today.name)[0], now=0)["povStart"] == "2026-12-09T00:00:00.000Z"
    prod = tmp_path / "prod.hawkai"
    printed = io.StringIO()
    tool.run([*args[:-1], str(prod)], now=NOW, out=printed)
    assert check_licence(licence_from_file(prod.read_bytes(), prod.name)[0], now=0)["licenceType"] == "production"
    assert "Type:             Production" in printed.getvalue()


def test_the_generator_refuses_a_bad_pov(tool, pem, tmp_path):
    args = ["--key", pem, "--installation-id", "HK-A", "--org", "Acme", "--users", "5", "--expires", "2027-01-31"]
    for extra, message in (
        (["--type", "pov", "--pov-start", "2027-02-01"], "before the licence's last day"),
        (["--type", "pov", "--pov-start", "01/01/2027"], "YYYY-MM-DD"),
        (["--pov-start", "2027-01-01"], "only for a POV licence"),
    ):
        with pytest.raises(tool.LicenceError, match=message):
            tool.run([*args, *extra, "--out", str(tmp_path / "x.hawkai")], now=NOW, out=io.StringIO())
    with pytest.raises(SystemExit):
        tool.run([*args, "--type", "trial"], now=NOW, out=io.StringIO())


def test_an_old_licence_file_inspects_as_production(tool, key, tmp_path):
    path = tmp_path / "old.hawkai"
    path.write_text(json.dumps({"format": "hawkai-licence", "v": 3, "licence": v3(key, "HK-A")}))
    printed = io.StringIO()
    assert tool.run(["--inspect", str(path)], now=NOW, out=printed) == 0
    assert "Type:             Production" in printed.getvalue()


# ---- The licence gate after the POV ends ---------------------------------------------------------------------------


def _pov(env, *, start="2026-11-20T00:00:00.000Z", expires="2026-12-01T00:00:00.000Z") -> dict[str, str]:
    client = env["client"]
    headers = owner_headers(env)
    response = upload(client, headers, v3_file(v3(env["key"], installation_id(env), licenceType="pov", povStart=start, expires=expires, issued="2026-11-20T00:00:00.000Z")))
    assert response.status_code == 200, response.text
    assert "(POV from 2026-11-20)" in response.json()["imported"]
    assert response.json()["licenceType"] == "pov" and response.json()["pov"]["start"] == start
    return headers


def test_after_the_pov_ends_the_report_session_and_licence_stay_open_and_nothing_else(env):
    client = env["client"]
    headers = _pov(env)
    me = client.get("/auth/me", headers=headers).json()
    assert me["licence"]["licenceType"] == "pov" and me["licence"]["pov"]["ended"] is False
    env["clock"].set("2026-12-05T00:00:00")
    for path in ("/settings/about", "/policies", "/dashboard/summary", "/reports/valueless", "/no-such-route"):
        response = client.get(path, headers=headers)
        assert response.status_code == 503, path
        assert response.json()["deactivated"] is True
    signed_in = sign_in(client, "owner@example.com")
    me = client.get("/auth/me", headers=signed_in)
    assert me.status_code == 200 and me.json()["licence"]["pov"]["ended"] is True
    assert client.get("/auth/tenants", headers=signed_in).status_code == 200
    assert client.get("/licence/status", headers=signed_in).status_code == 200
    live = client.get("/reports/value", headers=signed_in)
    assert live.status_code == 200, live.text
    assert live.json()["kind"] == "pov" and live.json()["period"]["start"] == "2026-11-20T00:00:00Z" and live.json()["period"]["end"] == "2026-12-01T00:00:00Z"
    made = client.post("/reports/value/snapshots", headers=signed_in, json={})
    assert made.status_code == 201, made.text
    assert client.get("/reports/value/snapshots", headers=signed_in).json()["items"][0]["id"] == made.json()["id"]
    assert client.get(f"/reports/value/snapshots/{made.json()['id']}", headers=signed_in).status_code == 200
    assert client.get("/reports/value/export/report.html", headers=signed_in).status_code == 200
    # Still the report's permission: someone without it gets nothing.
    assert client.get("/reports/value").status_code in {401, 403}


def test_the_report_routes_are_admin_only_and_tenant_scoped(env):
    from test_activation_licence import add_member

    client = env["client"]
    headers = owner_headers(env)
    add_member(env, "viewer@example.com", "viewer")
    viewer = sign_in(client, "viewer@example.com")
    assert client.get("/reports/value", headers=viewer).status_code == 403
    assert client.post("/reports/value/snapshots", headers=viewer, json={}).status_code == 403
    made = client.post("/reports/value/snapshots", headers=headers, json={"start": "2026-11-01", "end": "2026-11-24"}).json()
    add_member(env, "other@example.com", "owner", slug="other")
    other = sign_in(client, "other@example.com")
    assert other["X-Tenant-ID"] != headers["X-Tenant-ID"]
    assert client.get(f"/reports/value/snapshots/{made['id']}", headers=other).status_code == 404
    assert client.get("/reports/value/export/deck.pptx", headers=other, params={"snapshot_id": made["id"]}).status_code == 404
    assert client.get("/reports/value", headers=headers, params={"start": "2026-11-24", "end": "2026-11-01"}).status_code == 400
    assert client.get("/reports/value", headers=headers, params={"start": "yesterday"}).status_code == 400


# ---- The report on seeded data ---------------------------------------------------------------------------------------

T0 = datetime(2027, 1, 1, tzinfo=UTC)


@pytest.fixture()
def db(tmp_path, clock):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'report.sqlite3'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    clock.set("2027-01-20T00:00:00")
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _event(tenant_id, at, *, app="ChatGPT", decision="allow", user="a@acme.test", machine="m1", **meta) -> RuntimeEvent:
    return RuntimeEvent(
        tenant_id=tenant_id,
        source_surface=meta.pop("surface", "browser"),
        event_type=meta.pop("event_type", "browser_interaction_eval"),
        application=app,
        app_id=app.lower(),
        user_id=None,
        machine_id=machine,
        decision=decision,
        metadata_json={"user_email": user, "decision": decision, **meta},
        created_at=at,
    )


def seed(db) -> str:
    tenant = Tenant(name="Acme Bank", slug="acme")
    admin = User(email="admin@acme.test", full_name="Ada Lovelace", hashed_password="x")
    unnamed = User(email="ops@acme.test", full_name="", hashed_password="x")
    db.add_all([tenant, admin, unnamed])
    db.flush()
    t = tenant.id
    day = T0 + timedelta(days=2)
    db.add_all(
        [
            _event(t, day, decision="block", reason_codes=["pci_card_number"], department="Finance"),
            _event(t, day, decision="redact", reason_codes=["email_address", "api_key"], user="b@acme.test", machine="m2", department="Finance"),
            _event(t, day, decision="warn", reason_codes=["prompt_injection"], app="Claude", user="c@acme.test", machine="m3", department="Legal"),
            _event(t, day, decision="hold_for_approval", app="Claude", user="c@acme.test", machine="m3"),
            _event(t, day, decision="allow", app="DeepSeek", user="d@acme.test", machine="m4"),
            _event(t, day, decision="block", reason_codes=["jailbreak_attempt"], app="DeepSeek", user="d@acme.test", machine="m4"),
            _event(t, day, decision="allow", app="Gemini", surface="mcp", event_type="mcp_tool_call"),
            # Outside the period, and Hawk AI's own telemetry: not counted.
            _event(t, T0 - timedelta(days=3), decision="block", reason_codes=["pci_card_number"]),
            _event(t, day, decision="allow", app="hawk_extension", event_type="heartbeat"),
        ]
    )
    db.add_all(
        [
            DiscoveryApplication(tenant_id=t, tool_key="chatgpt", tool_name="ChatGPT", vendor="OpenAI", status="approved", first_seen_at=T0 - timedelta(days=30), last_seen_at=day),
            DiscoveryApplication(tenant_id=t, tool_key="deepseek", tool_name="DeepSeek", vendor="DeepSeek", status="discovered", provisional_risk_tier="HIGH", first_seen_at=day, last_seen_at=day),
            DiscoveryApplication(tenant_id=t, tool_key="claude", tool_name="Claude", vendor="Anthropic", status="monitoring", first_seen_at=day, last_seen_at=day),
        ]
    )
    db.add(
        Finding(
            tenant_id=t, source_surface="browser", ai_tool="DeepSeek", severity="high", finding_type="shadow_ai_discovered", risk_category="shadow_ai",
            dedupe_key="f1", department="Engineering", first_seen_at=day, last_seen_at=day,
        )
    )
    for action, n in (("policy.version.published", 2), ("policy_pack.created", 1), ("ai_system_approval.approved", 1), ("auth.login", 5), ("finding.ticket.created", 1)):
        for _ in range(n):
            db.add(AuditLog(tenant_id=t, actor_user_id=admin.id, actor_type="human", action=action, resource_type="x", resource_id="y", payload={}, created_at=day))
    db.add(AuditLog(tenant_id=t, actor_user_id=unnamed.id, actor_type="human", action="settings.general.updated", resource_type="x", resource_id="y", payload={}, created_at=day))
    db.add(AuditLog(tenant_id=t, actor_user_id=None, actor_type="system", action="policy.version.published", resource_type="x", resource_id="y", payload={}, created_at=day))
    db.commit()
    return t


def test_the_report_counts_what_happened_in_the_period(db):
    tenant_id = seed(db)
    licence = {"id": "lic-1", "type": "pov", "org": "Acme Bank", "povStart": "2027-01-01T00:00:00.000Z", "povEnd": "2027-01-15T00:00:00.000Z", "expires": "2027-01-15T00:00:00.000Z", "ended": True}
    start, end = reports.resolve_period(licence, now=datetime(2027, 1, 20, tzinfo=UTC))
    assert (start, end) == (T0, T0 + timedelta(days=14))
    report = reports.build_report(db, tenant_id=tenant_id, start=start, end=end, licence=licence)
    s = report["sections"]
    assert s["observed"]["interactions"] == 7
    assert s["actions"] == {**s["actions"], "blocked": 2, "masked": 1, "warned": 1, "held": 1, "allowed": 2, "protected": 3}
    assert s["detected"]["sensitive_total"] == 2
    assert {c["category"]: c["count"] for c in s["detected"]["sensitiveByCategory"]} == {"Payment cards": 1, "Secrets and credentials": 1, "Contact details": 1}
    assert s["detected"]["injection_attempts"] == 2 and s["detected"]["injectionStopped"] == 1
    assert s["actions"]["sensitiveProtected"] == 2
    assert s["adoption"]["people"] == 4 and s["adoption"]["devices"] == 4
    tools = {r["name"]: r for r in s["observed"]["tools"]}
    assert tools["ChatGPT"]["interactions"] == 2 and tools["ChatGPT"]["blocked"] == 1 and tools["ChatGPT"]["masked"] == 1
    assert "hawk_extension" not in tools
    assert s["observed"]["unsanctioned_count"] == 3  # DeepSeek, Claude, Gemini: only ChatGPT is approved
    assert s["observed"]["highRisk"] == 1 and s["observed"]["mcpEvents"] == 1
    assert {d["name"] for d in s["observed"]["departments"]} == {"Finance", "Legal", "Engineering"}
    assert s["detected"]["policyViolations"] == 1
    # The audit log: people's sign-ins and the system's own entries are not administrator activity.
    assert s["adoption"]["adminActions"] == 6 and s["adoption"]["policies_changed"] == 3
    # Administrators by their full name, the email only when no name is set.
    assert [a["admin"] for a in s["adoption"]["admins"]] == ["Ada Lovelace", "ops@acme.test"]
    assert s["actions"]["tickets"] == 1
    # The story.
    assert report["headline"]["sentence"] == "Hawk AI stopped 2 sensitive-data leaks across 4 AI tools in 14 days"
    assert report["headline"]["kicker"] == "Acme Bank · POV 1 Jan 2027 – 14 Jan 2027 · Ada Lovelace"
    assert any("Hawk AI blocked or masked 2 of them" in p for p in report["narrative"])
    assert [k["key"] for k in report["kpis"]] == ["protected", "tools", "people", "value"]
    assert any("shadow AI" in p for p in report["narrative"])
    assert any(r["title"] == "Decide on the unsanctioned AI tools" for r in report["recommendations"])
    assert report["nextSteps"][0].startswith("Agree the production scope")
    # End users are counted, not named.
    assert "a@acme.test" not in json.dumps(report)


def test_an_empty_period_still_makes_a_report(db):
    tenant = Tenant(name="Empty", slug="empty")
    db.add(tenant)
    db.commit()
    report = reports.build_report(db, tenant_id=tenant.id, start=T0, end=T0 + timedelta(days=30), licence={"id": "", "type": "production"})
    assert report["kind"] == "value" and report["headline"]["sentence"].startswith("No AI activity")
    assert report["sections"]["value"]["total"] == {"low": 0.0, "expected": 0.0}
    assert all(c["status"] == "not_met" for c in report["sections"]["criteria"])


# ---- The value model --------------------------------------------------------------------------------------------------


def test_the_value_model_maths_with_defaults_and_changed_assumptions(db):
    tenant = Tenant(name="Acme", slug="acme2")
    db.add(tenant)
    db.commit()
    inputs = {"sensitive_records_protected": 100, "automated_triage": 60, "unsanctioned_seats": 10, "evidence_items": 120}
    model = reports.value_model(inputs, reports.assumptions_for(db, tenant.id))
    lines = {l["key"]: l for l in model["lines"]}
    # 100 records × USD 150 × 1% / 3%
    assert (lines["exposure_avoided"]["low"], lines["exposure_avoided"]["expected"]) == (150.0, 450.0)
    # 60 detections × 5 / 10 minutes ÷ 60 × USD 58
    assert (lines["analyst_hours"]["low"], lines["analyst_hours"]["expected"]) == (290.0, 580.0)
    assert (lines["analyst_hours"]["hoursLow"], lines["analyst_hours"]["hoursExpected"]) == (5.0, 10.0)
    # 10 seats × USD 20 × 12 months × 25% / 50%
    assert (lines["licence_consolidation"]["low"], lines["licence_consolidation"]["expected"]) == (600.0, 1200.0)
    # 120 items × 5 / 15 minutes ÷ 60 × USD 36
    assert (lines["compliance_hours"]["low"], lines["compliance_hours"]["expected"]) == (360.0, 1080.0)
    assert model["total"] == {"low": 1400.0, "expected": 3310.0}
    assert model["label"].startswith("Estimate")
    sources = {a["key"]: a["source"] for a in model["assumptions"]}
    assert "IBM" in sources["breach_cost_per_record"] and "Cost of a Data Breach" in sources["breach_cost_per_record"]
    assert "Bureau of Labor Statistics" in sources["analyst_hourly_rate"]
    # An administrator changes an assumption; null puts it back.
    reports.save_settings(db, tenant.id, {"assumptions": {"breach_cost_per_record": 200, "exposure_to_incident_expected": 10}}, by="admin@acme.test")
    db.commit()
    changed = reports.value_model(inputs, reports.assumptions_for(db, tenant.id))
    assert {l["key"]: l for l in changed["lines"]}["exposure_avoided"]["expected"] == 2000.0
    assert [a for a in reports.assumptions_for(db, tenant.id) if a["key"] == "breach_cost_per_record"][0]["custom"] is True
    reports.save_settings(db, tenant.id, {"assumptions": {"breach_cost_per_record": None}}, by="admin@acme.test")
    assert [a for a in reports.assumptions_for(db, tenant.id) if a["key"] == "breach_cost_per_record"][0]["value"] == 150.0
    # A low above the expected is shown in order.
    reports.save_settings(db, tenant.id, {"assumptions": {"triage_minutes_low": 30}}, by="a")
    swapped = {l["key"]: l for l in reports.value_model(inputs, reports.assumptions_for(db, tenant.id))["lines"]}["analyst_hours"]
    assert swapped["low"] <= swapped["expected"]


def test_settings_are_checked(db):
    tenant = Tenant(name="Acme", slug="acme3")
    db.add(tenant)
    db.commit()
    for body, message in (
        ({"assumptions": {"nope": 1}}, "Unknown assumption"),
        ({"assumptions": {"breach_cost_per_record": -1}}, "between"),
        ({"assumptions": {"breach_cost_per_record": "1"}}, "must be a number"),
        ({"criteria": [{"title": ""}]}, "needs a title"),
        ({"criteria": [{"title": "x", "metric": "nope", "target": 1}]}, "Unknown metric"),
        ({"criteria": [{"title": "x", "metric": "people", "target": -1}]}, "target"),
        ({"criteria": [{"title": "x", "status": "done"}]}, "status"),
    ):
        with pytest.raises(reports.ReportError, match=message):
            reports.save_settings(db, tenant.id, body, by="a")
        db.rollback()
    view = reports.save_settings(
        db,
        tenant.id,
        {"criteria": [{"title": "50 people covered", "metric": "people", "target": 50}, {"title": "SOC sign-off", "status": "met", "evidence": "Signed 3 Jan"}]},
        by="admin@acme.test",
    )
    custom = [c for c in view["criteria"] if c["source"] == "custom"]
    assert [c["title"] for c in custom] == ["50 people covered", "SOC sign-off"]
    evaluated = reports.evaluate_criteria(view["criteria"], {"adoption": {"people": 12}})
    by_title = {c["title"]: c for c in evaluated}
    assert by_title["50 people covered"]["status"] == "in_progress" and by_title["50 people covered"]["evidence"] == "People using AI through Hawk AI: 12 (target 50)"
    assert by_title["SOC sign-off"]["status"] == "met" and by_title["People use AI through Hawk AI during the POV"]["status"] == "met"


# ---- Snapshots and the scheduled job ---------------------------------------------------------------------------------


def _use_db(monkeypatch, db, licence):
    monkeypatch.setattr(reports, "licence_context", lambda session: dict(licence))


def test_the_job_makes_a_daily_interim_and_one_final_snapshot_at_expiry(db, monkeypatch):
    tenant_id = seed(db)
    licence = {"id": "lic-pov", "type": "pov", "org": "Acme Bank", "povStart": "2027-01-01T00:00:00.000Z", "povEnd": "2027-01-15T00:00:00.000Z", "expires": "2027-01-15T00:00:00.000Z"}
    _use_db(monkeypatch, db, licence)
    during = datetime(2027, 1, 5, 10, tzinfo=UTC)
    assert reports.run_scheduled(db, now=during) == {"licenceType": "pov", "final": 0, "interim": 1}
    assert reports.run_scheduled(db, now=during + timedelta(hours=3)) == {"licenceType": "pov", "final": 0, "interim": 0}
    assert reports.run_scheduled(db, now=during + timedelta(days=1)) == {"licenceType": "pov", "final": 0, "interim": 1}
    after = datetime(2027, 1, 15, 0, 30, tzinfo=UTC)
    assert reports.run_scheduled(db, now=after) == {"licenceType": "pov", "final": 1, "interim": 0}
    assert reports.run_scheduled(db, now=after + timedelta(days=3)) == {"licenceType": "pov", "final": 0, "interim": 0}
    db.commit()
    rows = db.scalars(select(ValueReportSnapshot).order_by(ValueReportSnapshot.generated_at)).all()
    assert [r.kind for r in rows] == ["interim", "interim", "final"]
    final = rows[-1]
    assert final.tenant_id == tenant_id and final.licence_id == "lic-pov" and final.licence_type == "pov"
    assert final.generator_version == reports.GENERATOR_VERSION and final.generated_by == reports.SCHEDULED_BY
    assert reports._utc(final.period_start) == T0 and reports._utc(final.period_end) == datetime(2027, 1, 15, tzinfo=UTC)
    assert final.report["sections"]["actions"]["protected"] == 3
    # A production licence makes none.
    monkeypatch.setattr(reports, "licence_context", lambda session: {"id": "p", "type": "production"})
    assert reports.run_scheduled(db, now=after) == {"licenceType": "production", "final": 0, "interim": 0}


def test_the_job_runs_while_deactivated_and_freezes_the_final_report(env):
    from app.jobs import value_report_jobs

    _pov(env)
    env["clock"].set("2026-12-02T00:00:00")
    assert activation_service.licence_active() is False
    monkey_session = env["db"]
    import app.db.session as session_module

    original = session_module.SessionLocal
    session_module.SessionLocal = monkey_session
    try:
        result = value_report_jobs.snapshot_pov_reports()
    finally:
        session_module.SessionLocal = original
    assert result == {"licenceType": "pov", "final": 1, "interim": 0}
    with env["db"]() as db:
        assert [r.kind for r in db.scalars(select(ValueReportSnapshot)).all()] == ["final"]
    from app.jobs.celery_app import celery_app

    assert celery_app.conf.beat_schedule["pov-report-snapshots"]["task"] == value_report_jobs.SNAPSHOT_TASK


def test_replacing_a_pov_licence_freezes_its_final_report_first(env):
    client = env["client"]
    headers = _pov(env, expires="2027-01-01T00:00:00.000Z")
    env["clock"].set("2026-12-10T00:00:00")
    production = v3(env["key"], installation_id(env), id="lic-prod", issued="2026-12-09T00:00:00.000Z", expires="2027-12-01T00:00:00.000Z")
    assert upload(client, headers, v3_file(production)).status_code == 200
    with env["db"]() as db:
        rows = db.scalars(select(ValueReportSnapshot)).all()
        assert [(r.kind, r.licence_type) for r in rows] == [("final", "pov")]
        assert reports._utc(rows[0].period_end) == datetime(2026, 12, 10, tzinfo=UTC)
    # Under the production licence, the live report is a value report over the last 30 days.
    live = client.get("/reports/value", headers=headers).json()
    assert live["kind"] == "value" and live["period"]["days"] == 30


def test_the_retention_jobs_never_remove_snapshots(db, tmp_path, monkeypatch):
    tenant_id = seed(db)
    row = reports.create_snapshot(db, tenant_id=tenant_id, start=T0, end=T0 + timedelta(days=1), kind="manual", by="admin", licence={"id": "x", "type": "pov"})
    row.generated_at = datetime(2020, 1, 1, tzinfo=UTC)
    db.commit()
    from app.services.provider_signals import purge_expired_provider_signal_records
    from app.services.snapshot_service import cleanup_auditor_artifacts

    purge_expired_provider_signal_records(db, tenant_id=tenant_id, retention_days=1, now=datetime(2030, 1, 1, tzinfo=UTC), execute=True)
    monkeypatch.setenv("ARTIFACT_DIR", str(tmp_path / "artifacts"))
    cleanup_auditor_artifacts(db, retention_days=1)
    db.commit()
    assert db.get(ValueReportSnapshot, row.id) is not None
    # No retention or purge code touches the snapshots table.
    root = Path(__file__).resolve().parents[1] / "app"
    for path in [*root.glob("services/**/*.py"), *root.glob("jobs/*.py")]:
        if path.name in {"pov_report_service.py", "value_report_exports.py", "value_report_jobs.py"}:
            continue
        text = path.read_text(encoding="utf-8")
        if "retention" in text or "purge" in text:
            assert "ValueReportSnapshot" not in text and "value_report_snapshots" not in text, path


# ---- Exports --------------------------------------------------------------------------------------------------------


def test_the_exports_are_made_from_the_snapshot_and_audited(env):
    client = env["client"]
    headers = _pov(env)
    env["clock"].set("2026-11-28T00:00:00")
    made = client.post("/reports/value/snapshots", headers=headers, json={}).json()
    zipped = client.get("/reports/value/export/datasheets.zip", headers=headers, params={"snapshot_id": made["id"]})
    assert zipped.status_code == 200 and zipped.headers["content-type"] == "application/zip"
    assert "attachment" in zipped.headers["content-disposition"] and "pov-report" in zipped.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(zipped.content)) as archive:
        names = archive.namelist()
        assert "01_executive_summary.csv" in names and "06_value.csv" in names and "06b_assumptions.csv" in names and "README.txt" in names
        assumptions = archive.read("06b_assumptions.csv").decode("utf-8-sig")
        assert assumptions.splitlines()[0] == "assumption,value,unit,default,changed,source" and "IBM" in assumptions
    page = client.get("/reports/value/export/report.html", headers=headers, params={"snapshot_id": made["id"]})
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html")
    text = page.text
    assert "<script" not in text.lower() and "Hawk AI" in text and "Proof of Value" in text
    for heading in ("WHAT WE OBSERVED", "WHAT WE DETECTED", "WHAT HAWK AI DID", "Every assumption, with its source", "From proof to production", "NEXT STEPS"):
        assert heading in text, heading
    assert "checkmarx" not in text.lower()
    deck = client.get("/reports/value/export/deck.pptx", headers=headers)
    assert deck.status_code == 200 and deck.content[:2] == b"PK"
    from pptx import Presentation

    prs = Presentation(io.BytesIO(deck.content))
    assert round(prs.slide_width / 914400, 2) == 13.33 and prs.slide_height / 914400 == 7.5
    texts = [" ".join(shape.text_frame.text for shape in slide.shapes if shape.has_text_frame) for slide in prs.slides]
    assert "PROOF OF VALUE" in texts[0]
    assert any("WHAT WE DETECTED" in t for t in texts) and any("NEXT STEPS" in t for t in texts)
    assert all("Hawk AI" in t for t in texts)
    with env["db"]() as db:
        actions = [r.action for r in db.scalars(select(AuditLog).where(AuditLog.resource_type == "value_report")).all()]
    assert actions.count("value_report.generated") == 1 and actions.count("value_report.exported") == 3
    assert client.get("/reports/value/export/report.html", headers=headers, params={"snapshot_id": "nope"}).status_code == 404


def test_csv_cells_cannot_become_formulas():
    report = {"customer": "=HYPERLINK(\"x\")", "sections": {}, "period": {}, "kpis": [], "narrative": []}
    with zipfile.ZipFile(io.BytesIO(exports.datasheets(report))) as archive:
        assert "'=HYPERLINK" in archive.read("01_executive_summary.csv").decode("utf-8-sig")


def test_long_lists_continue_on_the_next_page(db):
    tenant_id = seed(db)
    report = reports.build_report(db, tenant_id=tenant_id, start=T0, end=T0 + timedelta(days=14), licence={"id": "x", "type": "pov", "org": "Acme"})
    report["sections"]["criteria"] = [{"title": f"Criterion {i}", "evidence": "e", "status": "met"} for i in range(23)]
    text = exports.html_report(report)
    assert "SUCCESS CRITERIA · 1 OF 3" in text and "SUCCESS CRITERIA · 3 OF 3" in text
    assert "Criterion 22" in text


def test_pages_are_balanced_so_a_continued_page_is_never_a_stub():
    sizes = lambda rows, *a, **k: [len(p) for p in exports._chunks(list(range(rows)), *a, **k)]  # noqa: E731
    assert sizes(6, 12, first=10) == [6]
    assert sizes(11, 12, first=10) == [8, 3]
    assert sizes(23) == [10, 7, 6]
    assert sizes(25, 12, first=10) == [10, 8, 7]
    assert sizes(0) == [0]
    assert exports.title_size("What we observed") == 28
    assert exports.title_size("Hawk AI stopped 107 sensitive-data leaks across 6 AI tools in 14 days") == 20
    assert exports.title_size("x" * 90) == 18


def test_the_deck_keeps_titles_clear_of_the_rule_and_fits_tables_on_their_slides(db):
    from pptx import Presentation

    tenant_id = seed(db)
    report = reports.build_report(db, tenant_id=tenant_id, start=T0, end=T0 + timedelta(days=14), licence={"id": "x", "type": "pov", "org": "Acme"})
    report["headline"]["sentence"] = "Hawk AI stopped 107 sensitive-data leaks across 6 AI tools in 14 days"
    report["sections"]["observed"]["tools"] = [
        {"name": f"Tool {i}", "interactions": 10 - i, "people": 1, "blocked": 0, "masked": 0, "status": "seen", "sanctioned": False} for i in range(6)
    ]
    prs = Presentation(io.BytesIO(exports.pptx_deck(report)))
    texts = [" ".join(shape.text_frame.text for shape in slide.shapes if shape.has_text_frame) for slide in prs.slides]
    # Six tools fit on the first observed slide; the nine assumptions on one slide.
    assert not any("WHAT WE OBSERVED · 2 OF" in t for t in texts)
    assert sum("VALUE · ASSUMPTIONS" in t for t in texts) == 1 and not any("ASSUMPTIONS · 1 OF" in t for t in texts)
    answer = prs.slides[1]
    title = next(sh for sh in answer.shapes if sh.has_text_frame and sh.text_frame.text.startswith("Hawk AI stopped 107"))
    assert title.text_frame.paragraphs[0].runs[0].font.size.pt == 20
    rule_top = min(sh.top for sh in answer.shapes if not sh.has_text_frame or not sh.text_frame.text) / 914400
    assert (title.top + title.height) / 914400 <= rule_top


def test_the_printable_report_is_fluid_on_screen_and_fixed_in_print(db):
    tenant_id = seed(db)
    report = reports.build_report(db, tenant_id=tenant_id, start=T0, end=T0 + timedelta(days=14), licence={"id": "x", "type": "pov", "org": "Acme"})
    text = exports.html_report(report)
    screen, printed = text.split("@media print")
    assert "max-width: 1100px" in screen and "width: calc(100% - 24px)" in screen and "width: 297mm" not in screen
    assert "repeat(auto-fit, minmax(min(200px, 100%), 1fr))" in screen and "overflow-x: hidden" in screen
    assert "width: 297mm" in printed and "repeat(4, 1fr)" in printed
    assert '<div class="tw"><table>' in text


# ---- Migration 0128 ---------------------------------------------------------------------------------------------------


def test_migration_0128_follows_the_head_and_makes_the_tables(tmp_path):
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from alembic.script import ScriptDirectory
    import importlib.util
    from sqlalchemy import inspect

    config = Config()
    config.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "app/db/migrations"))
    script = ScriptDirectory.from_config(config)
    assert script.get_heads() == ["0137_endpoint_enrollment_ai_system"]
    assert script.get_revision("0128_value_reports").down_revision == "0127_connector_items"
    path = Path(__file__).resolve().parents[1] / "app/db/migrations/versions/0128_value_reports.py"
    spec = importlib.util.spec_from_file_location("migration_0128", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'm.sqlite3'}")
    Tenant.__table__.create(bind=engine)
    with engine.begin() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()
    tables = set(inspect(engine).get_table_names())
    assert {"value_report_snapshots", "value_report_settings"} <= tables
    with engine.begin() as connection:
        with Operations.context(MigrationContext.configure(connection)):
            migration.downgrade()
    assert "value_report_snapshots" not in set(inspect(engine).get_table_names())
