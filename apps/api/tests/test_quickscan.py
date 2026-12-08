"""The AI Exposure QuickScan (app/services/quickscan_service.py, app/api/routers/quickscan.py, migration 0108): each
check with and without its source, not_checked behaviour, the score, tenant isolation, the permissions, that no raw
sensitive content reaches a run or a report, the fixes (preview, confirmation, audit, the real control they apply) and
the before/after comparison, end to end: seed → run → fail → Fix now → policy in the extension sync → rescan → pass."""

from __future__ import annotations

import datetime as dt
import json
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.permissions import ADMIN_ONLY, PERMISSION_BY_ID, default_permissions
from app.core.security import get_password_hash
from app.db.models.activity_audit import AIAction, AISession, DeploymentEndpoint, PromptPayload
from app.db.models.audit import AuditLog
from app.db.models.discovery import DiscoveryApplication
from app.db.models.github_repository_access import GitHubRepository, GitHubRepositoryAccess, GitHubRepositoryAIConnection, GitHubSourceOrganization
from app.db.models.monitoring import Connector, MonitoringSignal
from app.db.models.policy import PolicyPack, PolicyVersion, ToolFingerprint
from app.db.models.quickscan import QuickScanFix, QuickScanRun
from app.db.models.shadow_ai import ShadowAIEntity, ShadowAISignal
from app.db.models.tenant import Tenant
from app.db.models.user import User, UserTenantRole
from app.db.session import Base, get_db
from app.main import app
from app.services import compliance_service, quickscan_service as qs
from app.services.browser_extension_service import build_extension_policy_sync
from app.services.detection import profile as detection_profile

PASSWORD = "correct-Horse-2026"
FAKE_CARD = "4111 1111 1111 1111"
FAKE_CARD_DIGITS = "4111111111111111"
FAKE_KEY = "sk-proj-QUICKSCANFAKEKEY0123456789abcdefABCDEF"
NOW = dt.datetime.now(dt.timezone.utc)


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'qs.sqlite3'}", connect_args={"check_same_thread": False})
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

    monkeypatch.setattr(settings, "hawk_data_dir", str(tmp_path / "data"))
    monkeypatch.delenv("TIME_SYNC_NTP_SERVER", raising=False)
    monkeypatch.setattr(compliance_service, "kernel_clock", lambda: {"synchronized": True, "source": "kernel"})
    detection_profile.invalidate()
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        yield {"client": client, "db": factory}
    finally:
        client.close()
        app.dependency_overrides.clear()
        detection_profile.invalidate()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def member(env, email: str, role: str = "owner", slug: str = "acme") -> dict:
    with env["db"]() as db:
        tenant = db.scalar(select(Tenant).where(Tenant.slug == slug))
        if tenant is None:
            tenant = Tenant(name=slug.title(), slug=slug, is_active=True)
            db.add(tenant)
            db.flush()
        user = User(email=email, full_name=email.split("@")[0].title(), hashed_password=get_password_hash(PASSWORD), is_active=True)
        db.add(user)
        db.flush()
        db.add(UserTenantRole(user_id=user.id, tenant_id=tenant.id, role=role))
        db.commit()
        out = {"id": user.id, "tenant": tenant.id, "email": email}
    response = env["client"].post("/auth/login", json={"email": email, "password": PASSWORD})
    assert response.status_code == 200, response.text
    tokens = response.json()
    out["h"] = {"Authorization": f"Bearer {tokens['access_token']}", "X-Tenant-ID": tokens["selected_tenant_id"]}
    return out


def signal(db, tenant_id: str, signal_type: str, payload: dict, *, ago: dt.timedelta = dt.timedelta(minutes=5)) -> None:
    db.add(MonitoringSignal(tenant_id=tenant_id, signal_type=signal_type, severity="low", payload=payload, created_at=NOW - ago))


def heartbeat(db, tenant_id: str, endpoint_id: str, hostname: str, *, ago=dt.timedelta(minutes=5), healthy=True, tamper=False) -> None:
    payload = {"endpoint_id": endpoint_id, "hostname": hostname, "healthy": healthy, "extension_id": "hawk", "extension_version": "1.2.3"}
    if tamper:
        payload["extension_removal_control"] = {"classification": "unauthorized_disable_or_removal"}
    signal(db, tenant_id, "browser.extension_health_status", payload, ago=ago)


def seed_exposure(env, tenant_id: str) -> None:
    """A tenant with exposure in every pillar."""

    with env["db"]() as db:
        for n in range(4):
            db.add(DeploymentEndpoint(endpoint_id=f"e-{n}", tenant_id=tenant_id, hostname=f"laptop-{n}"))
        heartbeat(db, tenant_id, "e-0", "laptop-0")
        heartbeat(db, tenant_id, "e-1", "laptop-1", ago=dt.timedelta(days=3))
        # A prompt with a card number: only its category marker may ever reach the scan's output.
        signal(db, tenant_id, "browser.prompt_submitted", {
            "prompt": f"please pay with {FAKE_CARD}", "prompt_text": f"card {FAKE_CARD_DIGITS}", "domain": "chat.deepseek.com",
            "input_signal_types": ["sensitive_entity:credit_card", "sensitive_data_detected"], "action_taken": "allow",
        })
        db.add(AISession(session_id="s-1", tenant_id=tenant_id, ai_app="DeepSeek"))
        db.add(AIAction(action_id="a-1", tenant_id=tenant_id, session_id="s-1", action_type="prompt", ai_app="DeepSeek", enforcement_action="allowed"))
        db.flush()
        db.add(PromptPayload(action_id="a-1", raw_prompt=f"my card {FAKE_CARD}", redacted_prompt="my card [credit_card]", pii_detected=True, sensitive_entities=[{"entity_type": "credit_card", "text": FAKE_CARD}]))
        db.add(DiscoveryApplication(tenant_id=tenant_id, tool_key="deepseek_chat", tool_name="DeepSeek Chat", vendor="DeepSeek", status="discovered", provisional_risk_tier="HIGH", metadata_json={"domain": "chat.deepseek.com", "account_type": "personal"}, last_seen_at=NOW))
        db.add(ShadowAIEntity(tenant_id=tenant_id, canonical_name="DeepSeek Chat", provisional_risk_tier="HIGH", unique_users=7, source_surfaces=["browser"], metadata_json={}, last_seen=NOW))
        db.add(ShadowAISignal(tenant_id=tenant_id, source_surface="proxy", source_event_id="ev-1", domain="api.openai.com", user_id="u-1", created_at=NOW))
        db.add(ShadowAISignal(tenant_id=tenant_id, source_surface="dns", source_event_id="ev-2", domain="eastus.openai.azure.com", user_id="u-2", created_at=NOW))
        db.add(ToolFingerprint(tenant_id=tenant_id, mcp_server_id="filesystem", tool_name="write_file", manifest_hash="m", description_hash="d", schema_hash="s", examples_hash="e", trust_status="changed"))
        db.add(ToolFingerprint(tenant_id=tenant_id, mcp_server_id="filesystem", tool_name="read_file", manifest_hash="m2", description_hash="d", schema_hash="s", examples_hash="e", trust_status="approved"))
        db.commit()


def run_scan(env, headers) -> dict:
    response = env["client"].post("/quickscan/run", headers=headers)
    assert response.status_code == 202, response.text
    run = response.json()
    assert run["status"] == "completed" and run["dispatch"] == "inline"
    return env["client"].get(f"/quickscan/runs/{run['id']}", headers=headers).json()


def check(run: dict, check_id: str) -> dict:
    return next(c for c in run["checks"] if c["id"] == check_id)


def apply_fix(env, run_id: str, headers: dict, body: dict):
    """Fix now as the console does it: the dry run, then confirm=true with the preview's id."""

    plain = {k: v for k, v in body.items() if k not in {"confirm", "previewId"}}
    preview = env["client"].post(f"/quickscan/runs/{run_id}/fixes/preview", headers=headers, json=plain)
    assert preview.status_code == 200, preview.text
    assert preview.json()["previewId"], preview.json()
    return env["client"].post(f"/quickscan/runs/{run_id}/fixes", headers=headers, json={**plain, "confirm": True, "previewId": preview.json()["previewId"]})


# --- Permissions ------------------------------------------------------------------------------------------------------


def test_permissions_are_in_the_catalogue_for_owners_and_admins():
    assert PERMISSION_BY_ID["quickscan.run"].level == "manage"
    assert PERMISSION_BY_ID["quickscan.read"].level == "review"
    assert not {"quickscan.run", "quickscan.read"} & ADMIN_ONLY
    for role in ("owner", "admin"):
        assert {"quickscan.run", "quickscan.read"} <= default_permissions(role)
    assert "quickscan.read" in default_permissions("auditor") and "quickscan.run" not in default_permissions("auditor")
    for role in ("operator", "viewer"):
        assert not {"quickscan.run", "quickscan.read"} & default_permissions(role)


def test_who_may_run_and_read(env):
    owner = member(env, "owner@acme.test")
    auditor = member(env, "auditor@acme.test", "auditor")
    operator = member(env, "operator@acme.test", "operator")
    viewer = member(env, "viewer@acme.test", "viewer")
    run = run_scan(env, owner["h"])
    for who in (auditor, operator, viewer):
        assert env["client"].post("/quickscan/run", headers=who["h"]).status_code == 403
    assert env["client"].get("/quickscan/runs", headers=auditor["h"]).status_code == 200
    assert env["client"].get(f"/quickscan/runs/{run['id']}/report", headers=auditor["h"]).status_code == 200
    for who in (operator, viewer):
        assert env["client"].get("/quickscan/runs", headers=who["h"]).status_code == 403
        assert env["client"].get(f"/quickscan/runs/{run['id']}", headers=who["h"]).status_code == 403
    assert env["client"].post(f"/quickscan/runs/{run['id']}/fixes/preview", headers=auditor["h"], json={}).status_code == 403


# --- Not checked: nothing connected -------------------------------------------------------------------------------------


def test_an_empty_tenant_is_not_checked_never_a_fake_pass(env):
    owner = member(env, "owner@acme.test")
    run = run_scan(env, owner["h"])
    for check_id in ("browser.coverage", "browser.heartbeat", "data.sensitive", "shadow.apps", "shadow.apis", "agent.mcp", "agent.github", "agent.oauth", "agent.connectors"):
        c = check(run, check_id)
        assert c["status"] == "not_checked", (check_id, c)
        assert c["summary"].startswith("Not checked — ")
        assert c["connect"] and c["connect"]["href"].startswith("/")
        assert c["source"]["connected"] is False
    # Hawk AI's own policy is always readable: no active policy is a real finding.
    assert check(run, "policy.posture")["status"] == "fail"
    # Only policy posture ran: the browser pillar is scored from it alone, the others have no score.
    assert run["pillars"]["browser"]["score"] == 0 and run["pillars"]["browser"]["checked"] == 1
    assert run["pillars"]["shadow"]["score"] is None and run["pillars"]["agent"]["score"] is None
    assert run["score"] == 0
    assert run["summary"]["counts"]["not_checked"] == 9
    assert run["summary"]["coverage"] == 10


# --- Each check -----------------------------------------------------------------------------------------------------------


def test_checks_on_a_tenant_with_exposure(env):
    owner = member(env, "owner@acme.test")
    seed_exposure(env, owner["tenant"])
    run = run_scan(env, owner["h"])

    coverage = check(run, "browser.coverage")
    assert coverage["status"] == "fail"
    assert coverage["evidence"]["devices"] == 4 and coverage["evidence"]["active"] == 1 and coverage["evidence"]["coveragePercent"] == 25.0
    assert {i["state"] for i in coverage["items"]} == {"missing", "stale"}
    assert coverage["fixes"][0]["action"] == "show_deploy"

    heart = check(run, "browser.heartbeat")
    assert heart["status"] == "fail" and heart["evidence"]["stale"] == 1  # 1 of 2 reporting > 10%

    data = check(run, "data.sensitive")
    assert data["status"] == "fail" and data["severity"] == "critical"
    card = next(i for i in data["items"] if i["category"] == "credit_card")
    assert card["hits"] == 2 and card["controlled"] is False and card["highRisk"] is True
    assert {"action": "enforce_dlp", "target": "credit_card"}.items() <= data["fixes"][0].items()

    apps = check(run, "shadow.apps")
    assert apps["status"] == "fail"
    deepseek = next(i for i in apps["items"] if i["key"] == "deepseek_chat")
    assert deepseek["users"] == 7 and deepseek["accountType"] == "personal" and deepseek["riskTier"] == "HIGH"
    # The catalogue adds DeepSeek's own domain to what was observed, so blocking covers the apex too.
    assert deepseek["domains"] == ["chat.deepseek.com", "deepseek.com"]
    assert apps["evidence"]["personalAccounts"] == 1

    apis = check(run, "shadow.apis")
    assert apis["status"] == "warn"
    assert {i["provider"] for i in apis["items"]} == {"OpenAI", "Azure OpenAI"}
    assert "keys not checked" in apis["summary"]

    mcp = check(run, "agent.mcp")
    assert mcp["status"] == "fail" and mcp["evidence"] == {"servers": 1, "tools": 2, "changed": 1, "unreviewed": 0}
    assert mcp["fixes"][0]["action"] == "open_revoke"

    mapping = check(run, "compliance.mapping")
    assert mapping["pillar"] is None and mapping["status"] == "warn"
    assert [i["pack"] for i in mapping["items"][:3]] == ["desc-isr", "uae-pdpl", "dpdp-india"]
    assert all(c["source"]["label"] for c in run["checks"])


def test_browser_checks_pass_when_every_device_reports(env):
    owner = member(env, "owner@acme.test")
    with env["db"]() as db:
        for n in range(3):
            db.add(DeploymentEndpoint(endpoint_id=f"e-{n}", tenant_id=owner["tenant"], hostname=f"pc-{n}"))
            heartbeat(db, owner["tenant"], f"e-{n}", f"pc-{n}")
        db.commit()
    run = run_scan(env, owner["h"])
    assert check(run, "browser.coverage")["status"] == "pass"
    assert check(run, "browser.heartbeat")["status"] == "pass"
    # Telemetry exists (heartbeats are not prompts): with no prompt data the data check stays not checked.
    assert check(run, "data.sensitive")["status"] == "not_checked"


def test_tampered_extension_fails(env):
    owner = member(env, "owner@acme.test")
    with env["db"]() as db:
        heartbeat(db, owner["tenant"], "e-1", "pc-1", tamper=True)
        heartbeat(db, owner["tenant"], "e-2", "pc-2")
        db.commit()
    heart = check(run_scan(env, owner["h"]), "browser.heartbeat")
    assert heart["status"] == "fail" and heart["evidence"]["tampered"] == 1 and heart["severity"] == "high"


def test_github_and_oauth_checks(env):
    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    with env["db"]() as db:
        conn = Connector(tenant_id=tid, name="M365", connector_type="saas", provider_key="microsoft_365", enabled=True, config={}, metadata_json={})
        db.add(conn)
        org = GitHubSourceOrganization(tenant_id=tid, host="github.com", external_organization_id="1", login="acme")
        db.add(org)
        db.flush()
        repo = GitHubRepository(tenant_id=tid, source_organization_id=org.id, host="github.com", external_repository_id="r1", full_name="acme/api", first_seen_at=NOW, last_seen_at=NOW, operation_controls_json={"READ": "ALLOW", "EDIT": "ALLOW", "COMMIT": "BLOCK", "PUSH": "BLOCK", "PULL": "ALLOW"})
        db.add(repo)
        db.flush()
        db.add(GitHubRepositoryAIConnection(tenant_id=tid, repository_id=repo.id, client_name="Claude Code", source_surface="mcp", first_seen_at=NOW, last_seen_at=NOW))
        db.add(GitHubRepositoryAccess(tenant_id=tid, repository_id=repo.id, external_principal_id="ai-bot", principal_type="app", access_path="direct", permission="admin"))
        signal(db, tid, "connector.oauth_consent", {"oauth_app": {"app_id": "app-1", "name": "Otter.ai Notetaker", "scopes": ["Mail.Read", "Files.Read.All"], "users": ["u1", "u2"]}, "high_privilege_scopes": ["Files.Read.All"]})
        signal(db, tid, "connector.oauth_consent", {"oauth_app": {"app_id": "app-2", "name": "Expense Tool", "scopes": ["User.Read"]}, "high_privilege_scopes": []})
        db.commit()
    run = run_scan(env, owner["h"])
    gh = check(run, "agent.github")
    assert gh["status"] == "fail" and gh["evidence"]["adminAppGrants"] == 1 and gh["evidence"]["writeAllowed"] == 1
    oauth = check(run, "agent.oauth")
    assert oauth["status"] == "fail" and oauth["evidence"]["aiAppsWithBroadScopes"] == 1
    assert oauth["items"][0]["app"] == "Otter.ai Notetaker" and oauth["items"][0]["users"] == 2


def test_leaked_ai_keys_show_only_a_fingerprint_and_location(env):
    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    with env["db"]() as db:
        db.add(GitHubSourceOrganization(tenant_id=tid, host="github.com", external_organization_id="1", login="acme"))
        signal(db, tid, "github.secret_scanning_alert", {"secret_type": "openai_api_key", "secret": FAKE_KEY, "repository": "acme/api", "path": "config/settings.py", "line": 12})
        signal(db, tid, "github.secret_scanning_alert", {"secret_type": "slack_token", "secret": "xoxb-not-an-ai-key", "repository": "acme/api", "path": "a.py"})
        db.commit()
    run = run_scan(env, owner["h"])
    apis = check(run, "shadow.apis")
    assert apis["status"] == "fail" and apis["evidence"]["aiKeys"] == 1
    key = next(i for i in apis["items"] if i["kind"] == "api_key")
    assert key["location"] == "acme/api:config/settings.py line 12" and len(key["fingerprint"]) == 16
    assert "LLM API traffic not checked" in apis["summary"]
    report = env["client"].get(f"/quickscan/runs/{run['id']}/report", headers=owner["h"]).text
    html = env["client"].get(f"/quickscan/runs/{run['id']}/report?format=html", headers=owner["h"]).text
    for text in (json.dumps(run), report, html):
        assert FAKE_KEY not in text and "QUICKSCANFAKEKEY" not in text


def test_llm_api_host_matching():
    assert qs.match_llm_api_host("api.openai.com") == "OpenAI"
    assert qs.match_llm_api_host("https://myco.openai.azure.com/openai/deployments") == "Azure OpenAI"
    assert qs.match_llm_api_host("bedrock-runtime.us-east-1.amazonaws.com") == "Amazon Bedrock"
    assert qs.match_llm_api_host("api.anthropic.com:443") == "Anthropic"
    for host in ("generativelanguage.googleapis.com", "api.mistral.ai", "api.cohere.com", "api.groq.com", "api.deepseek.com", "openrouter.ai"):
        assert qs.match_llm_api_host(host), host
    assert qs.match_llm_api_host("openai.com") is None
    assert qs.match_llm_api_host("evil-openai.azure.com.attacker.net") is None
    assert qs.match_llm_api_host("s3.us-east-1.amazonaws.com") is None


# --- Score ----------------------------------------------------------------------------------------------------------------


def test_score_weights_are_transparent():
    def c(check_id, status):
        meta = qs.CHECKS[check_id]
        return {"id": check_id, "pillar": meta["pillar"], "weight": meta["weight"], "status": status}

    results = [
        c("browser.coverage", "pass"), c("browser.heartbeat", "fail"), c("data.sensitive", "warn"), c("policy.posture", "not_checked"),
        c("shadow.apps", "pass"), c("shadow.apis", "pass"),
        c("agent.mcp", "not_checked"), c("agent.github", "not_checked"), c("agent.oauth", "not_checked"),
        c("compliance.mapping", "warn"),
    ]
    overall, pillars, summary = qs.score_checks(results)
    # Browser: (100*3 + 0*2 + 50*3) / 8 = 56.25 → 56; Shadow 100; Agent not scored.
    assert pillars["browser"]["score"] == 56 and pillars["shadow"]["score"] == 100 and pillars["agent"]["score"] is None
    assert overall == round((56 * 35 + 100 * 35) / 70) == 78
    assert summary["counts"] == {"pass": 3, "warn": 1, "fail": 1, "not_checked": 4}
    assert summary["coverage"] == round(100 * 5 / 9)
    assert summary["weights"]["pillars"] == {"browser": 35, "shadow": 35, "agent": 30}
    assert qs.score_checks([c("agent.mcp", "not_checked")])[0] is None


# --- Isolation and privacy ----------------------------------------------------------------------------------------------


def test_tenant_isolation(env):
    alice = member(env, "alice@acme.test", slug="acme")
    bob = member(env, "bob@globex.test", slug="globex")
    seed_exposure(env, alice["tenant"])
    alice_run = run_scan(env, alice["h"])
    bob_run = run_scan(env, bob["h"])
    assert check(bob_run, "shadow.apps")["status"] == "not_checked"
    assert check(bob_run, "agent.mcp")["status"] == "not_checked"
    assert env["client"].get(f"/quickscan/runs/{alice_run['id']}", headers=bob["h"]).status_code == 404
    assert env["client"].get(f"/quickscan/runs/{alice_run['id']}/report", headers=bob["h"]).status_code == 404
    assert [r["id"] for r in env["client"].get("/quickscan/runs", headers=bob["h"]).json()["items"]] == [bob_run["id"]]
    preview = env["client"].post(f"/quickscan/runs/{alice_run['id']}/fixes/preview", headers=bob["h"], json={"checkId": "shadow.apps", "action": "block_app", "target": "deepseek_chat"})
    assert preview.status_code == 404


def test_no_raw_sensitive_content_in_runs_or_reports(env):
    owner = member(env, "owner@acme.test")
    seed_exposure(env, owner["tenant"])
    run = run_scan(env, owner["h"])
    report_json = env["client"].get(f"/quickscan/runs/{run['id']}/report", headers=owner["h"])
    report_html = env["client"].get(f"/quickscan/runs/{run['id']}/report?format=html", headers=owner["h"])
    assert report_html.headers["content-disposition"].startswith("attachment;")
    assert "text/html" in report_html.headers["content-type"]
    with env["db"]() as db:
        stored = json.dumps([r.checks for r in db.scalars(select(QuickScanRun)).all()])
    for text in (json.dumps(run), report_json.text, report_html.text, stored):
        assert FAKE_CARD not in text and FAKE_CARD_DIGITS not in text and "please pay" not in text
    assert "Payment card numbers" in report_html.text


def test_a_second_run_while_one_runs_is_refused(env):
    owner = member(env, "owner@acme.test")
    with env["db"]() as db:
        db.add(QuickScanRun(tenant_id=owner["tenant"], status="running", pillars={}, checks=[], summary={}, created_at=dt.datetime.now(dt.timezone.utc)))
        db.commit()
    assert env["client"].post("/quickscan/run", headers=owner["h"]).status_code == 409


def test_worker_dispatch_and_inline_fallback(env, monkeypatch):
    from app.api.routers import quickscan as router
    from app.jobs import quickscan_jobs

    owner = member(env, "owner@acme.test")
    monkeypatch.setattr(router, "run_inline", lambda: False)
    queued = []
    monkeypatch.setattr(quickscan_jobs.run_quickscan, "apply_async", lambda **kw: queued.append(kw))
    response = env["client"].post("/quickscan/run", headers=owner["h"])
    assert response.status_code == 202 and response.json()["status"] == "queued" and response.json()["dispatch"] == "worker"
    assert queued and queued[0]["args"][1] == response.json()["id"]

    # The worker task runs the queued run (LicensedTask: the licence and terms are stubbed by conftest).
    monkeypatch.setattr("app.db.session.SessionLocal", env["db"])
    assert quickscan_jobs.run_quickscan.run(owner["tenant"], response.json()["id"])["status"] == "completed"

    def broken(**kw):
        raise ConnectionError("redis://:secret@broker down")

    monkeypatch.setattr(quickscan_jobs.run_quickscan, "apply_async", broken)
    fallback = env["client"].post("/quickscan/run", headers=owner["h"])
    assert fallback.status_code == 202 and fallback.json()["dispatch"] == "inline" and fallback.json()["status"] == "completed"
    assert "broker down" not in fallback.text and "redis://" not in fallback.text


# --- Fix now and the before/after -------------------------------------------------------------------------------------


def test_end_to_end_fail_fix_now_extension_sync_rescan_pass(env):
    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    seed_exposure(env, tid)
    first = run_scan(env, owner["h"])
    assert check(first, "shadow.apps")["status"] == "fail"
    assert check(first, "data.sensitive")["status"] == "fail"
    assert check(first, "policy.posture")["status"] == "fail"

    # Preview first: nothing changes, and applying without confirmation is refused.
    body = {"checkId": "shadow.apps", "action": "block_app", "target": "deepseek_chat"}
    preview = env["client"].post(f"/quickscan/runs/{first['id']}/fixes/preview", headers=owner["h"], json=body)
    assert preview.status_code == 200, preview.text
    assert preview.json()["confirmRequired"] is True and preview.json()["mayApply"] is True
    assert preview.json()["extensionSync"] == {"blocked_domains": ["chat.deepseek.com", "deepseek.com"]}
    with env["db"]() as db:
        assert "chat.deepseek.com" not in build_extension_policy_sync(db, tenant_id=tid).blocked_domains
    assert env["client"].post(f"/quickscan/runs/{first['id']}/fixes", headers=owner["h"], json=body).status_code == 400

    applied = apply_fix(env, first["id"], owner["h"], body)
    assert applied.status_code == 201, applied.text
    assert applied.json()["outcome"]["status"] == "blocked"

    # DLP: block card numbers.
    dlp = {"checkId": "data.sensitive", "action": "enforce_dlp", "target": "credit_card", "mode": "block", "confirm": True}
    assert env["client"].post(f"/quickscan/runs/{first['id']}/fixes/preview", headers=owner["h"], json=dlp).json()["mode"] == "block"
    applied_dlp = apply_fix(env, first["id"], owner["h"], dlp)
    assert applied_dlp.status_code == 201, applied_dlp.text
    assert applied_dlp.json()["outcome"]["createdPack"] is True

    with env["db"]() as db:
        sync = build_extension_policy_sync(db, tenant_id=tid)
        assert "chat.deepseek.com" in sync.blocked_domains
        assert qs.DLP_PATTERNS["credit_card"] in sync.interaction_rules["sensitive_patterns"]
        # Block mode: the extension blocks; it does not start redacting.
        assert sync.interaction_rules["redaction"]["enabled"] is False
        version = db.get(PolicyVersion, applied_dlp.json()["outcome"]["policyVersionId"])
        guardian = next(g for g in version.guardian_contracts if g.get("categories") == ["credit_card"])
        assert guardian["decision"]["on_fail"] == "block" and guardian["quickscan"]["run_id"] == first["id"]
        assert db.get(PolicyPack, version.pack_id).status == "active"
        app_row = db.scalar(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tid, DiscoveryApplication.tool_key == "deepseek_chat"))
        assert app_row.status == "blocked" and app_row.metadata_json["quickscan"]["run_id"] == first["id"]
        fixes = db.scalars(select(QuickScanFix).where(QuickScanFix.tenant_id == tid)).all()
        assert {(f.run_id, f.check_id, f.action) for f in fixes} == {(first["id"], "shadow.apps", "block_app"), (first["id"], "data.sensitive", "enforce_dlp")}
        audits = db.scalars(select(AuditLog).where(AuditLog.tenant_id == tid, AuditLog.action == "quickscan.fix.applied")).all()
        assert len(audits) == 2 and all(a.resource_id == first["id"] for a in audits)

    second = run_scan(env, owner["h"])
    assert check(second, "shadow.apps")["status"] == "pass"
    assert check(second, "data.sensitive")["status"] == "pass"
    assert check(second, "policy.posture")["status"] == "pass"
    assert second["previousRunId"] == first["id"]
    comparison = env["client"].get(f"/quickscan/runs/{second['id']}/compare", headers=owner["h"]).json()
    rows = {r["id"]: r for r in comparison["checks"]}
    assert rows["shadow.apps"] == {"id": "shadow.apps", "title": "Shadow AI apps", "before": "fail", "after": "pass", "change": "improved"}
    assert rows["data.sensitive"]["change"] == "improved"
    assert comparison["delta"] > 0 and len(comparison["fixesBetween"]) == 2
    # A fix from a run must be one that run offered.
    stale = env["client"].post(f"/quickscan/runs/{second['id']}/fixes", headers=owner["h"], json={**body, "confirm": True})
    assert stale.status_code == 409


def test_redact_mode_and_existing_policy_gets_a_new_version(env):
    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    seed_exposure(env, tid)
    with env["db"]() as db:
        pack = PolicyPack(tenant_id=tid, name="Corp", description="", status="active")
        db.add(pack)
        db.flush()
        from app.services.policy_service import build_default_policy_contract

        contract = build_default_policy_contract(pack.id, created_by="t")
        db.add(PolicyVersion(tenant_id=tid, pack_id=pack.id, version="1.0.0", scope=contract["scope"], enforcement_defaults=contract["enforcement_defaults"], guardian_contracts=contract["guardian_contracts"], contract_json=contract, created_at=NOW - dt.timedelta(days=1)))
        db.commit()
        pack_id = pack.id
    run = run_scan(env, owner["h"])
    fix = apply_fix(env, run["id"], owner["h"], {"checkId": "data.sensitive", "action": "enforce_dlp", "target": "credit_card", "mode": "redact"})
    assert fix.status_code == 201, fix.text
    outcome = fix.json()["outcome"]
    assert outcome["createdPack"] is False and outcome["policyPackId"] == pack_id and outcome["policyVersion"] == "1.0.1"
    with env["db"]() as db:
        assert qs.latest_active_policy_version(db, tid).id == outcome["policyVersionId"]
        assert qs.dlp_policy_categories(qs.latest_active_policy_version(db, tid)) == {"credit_card": "redact"}
        # "Redact (mask the value, let the prompt through)" reaches the browser: the extension redacts, not blocks.
        assert build_extension_policy_sync(db, tenant_id=tid).interaction_rules["redaction"] == {"enabled": True, "domains": []}
    bad =env["client"].post(f"/quickscan/runs/{run['id']}/fixes/preview", headers=owner["h"], json={"checkId": "data.sensitive", "action": "enforce_dlp", "target": "credit_card", "mode": "allow"})
    assert bad.status_code == 400


def test_fix_needs_the_permission_of_what_it_changes(env):
    owner = member(env, "owner@acme.test")
    seed_exposure(env, owner["tenant"])
    run = run_scan(env, owner["h"])
    from app.services import iam_service

    with env["db"]() as db:
        role = iam_service.save_role(db, owner["tenant"], None, name="Scanner", description="", permissions=["quickscan.run", "quickscan.read"], actor_permissions=frozenset(PERMISSION_BY_ID), actor_role_key="owner")
        user = User(email="scanner@acme.test", full_name="Scanner", hashed_password=get_password_hash(PASSWORD), is_active=True)
        db.add(user)
        db.flush()
        db.add(UserTenantRole(user_id=user.id, tenant_id=owner["tenant"], role=role.key))
        db.commit()
    tokens = env["client"].post("/auth/login", json={"email": "scanner@acme.test", "password": PASSWORD}).json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}", "X-Tenant-ID": owner["tenant"]}
    body = {"checkId": "shadow.apps", "action": "block_app", "target": "deepseek_chat"}
    preview = env["client"].post(f"/quickscan/runs/{run['id']}/fixes/preview", headers=headers, json=body)
    assert preview.status_code == 200 and preview.json()["mayApply"] is False
    assert env["client"].post(f"/quickscan/runs/{run['id']}/fixes", headers=headers, json={**body, "confirm": True}).status_code == 403


def test_guidance_fixes_change_nothing(env):
    owner = member(env, "owner@acme.test")
    seed_exposure(env, owner["tenant"])
    run = run_scan(env, owner["h"])
    preview = env["client"].post(f"/quickscan/runs/{run['id']}/fixes/preview", headers=owner["h"], json={"checkId": "browser.coverage", "action": "show_deploy", "target": "all"}).json()
    assert preview["mutates"] is False and preview["link"]["href"] == "/deploy"
    assert {d["device"] for d in preview["affected"]} == {"laptop-1", "laptop-2", "laptop-3"}
    applied = env["client"].post(f"/quickscan/runs/{run['id']}/fixes", headers=owner["h"], json={"checkId": "browser.coverage", "action": "show_deploy", "target": "all", "confirm": True})
    assert applied.status_code == 409
    revoke = env["client"].post(f"/quickscan/runs/{run['id']}/fixes/preview", headers=owner["h"], json={"checkId": "agent.mcp", "action": "open_revoke", "target": "mcp"}).json()
    assert revoke["link"]["href"] == "/ai-tools-usage"


def test_baseline_policy_fix(env):
    owner = member(env, "owner@acme.test")
    run = run_scan(env, owner["h"])
    posture = check(run, "policy.posture")
    assert posture["fixes"] == [{"action": "enable_baseline_policy", "target": "baseline", "label": "Turn on the baseline policy"}]
    applied = apply_fix(env, run["id"], owner["h"], {"checkId": "policy.posture", "action": "enable_baseline_policy", "target": "baseline"})
    assert applied.status_code == 201, applied.text
    assert check(run_scan(env, owner["h"]), "policy.posture")["status"] == "pass"


def test_extension_markers_count_and_built_in_blocks_still_offer_a_policy(env):
    """What the real browser extension sends for a blocked card (sensitive_entity:credit_card) and a phone number
    (pii:phone) counts as a detection; a category stopped only by the extension's built-in check is a warning with a
    Fix now, never a pass that says a policy blocks it."""

    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    with env["db"]() as db:
        signal(db, tid, "browser.prompt_blocked", {"domain": "claude.ai", "action_taken": "block", "input_signal_types": ["sensitive_data_pattern", "sensitive_entity:credit_card"]})
        signal(db, tid, "browser.prompt_blocked", {"domain": "claude.ai", "action_taken": "block", "input_signal_types": ["sensitive_data_pattern", "pii:phone"]})
        db.commit()
    run = run_scan(env, owner["h"])
    data = check(run, "data.sensitive")
    assert {i["category"] for i in data["items"]} == {"credit_card", "phone"}
    assert data["status"] == "warn"
    assert "built-in check" in data["summary"] and "no policy" in data["summary"]
    assert all(i["blockedWithoutPolicy"] and not i["controlled"] for i in data["items"])
    assert {f["target"] for f in data["fixes"] if f["action"] == "enforce_dlp"} == {"credit_card", "phone"}

    applied = apply_fix(env, run["id"], owner["h"], {"checkId": "data.sensitive", "action": "enforce_dlp", "target": "credit_card", "mode": "block"})
    assert applied.status_code == 201, applied.text
    after = check(run_scan(env, owner["h"]), "data.sensitive")
    card = next(i for i in after["items"] if i["category"] == "credit_card")
    assert card["controlled"] is True and card["blockedWithoutPolicy"] is False


def test_an_app_seen_by_host_and_by_provider_is_one_row_and_one_decision(env):
    """Discovery keeps chat.deepseek.com (the host the extension and DNS saw) next to deepseek_chat (the provider
    catalogue's record), as older releases did: the scan lists DeepSeek once, by its product name, and blocking it
    leaves one record, keyed by the catalogue entry, with the host as an attribute."""

    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    with env["db"]() as db:
        db.add(DiscoveryApplication(tenant_id=tid, tool_key="deepseek_chat", tool_name="deepseek_chat", vendor="DeepSeek", status="discovered", provisional_risk_tier="CRITICAL", metadata_json={"display_name": "DeepSeek", "provider_id": "deepseek_chat"}, last_seen_at=NOW))
        db.add(DiscoveryApplication(tenant_id=tid, tool_key="chat_deepseek_com", tool_name="chat.deepseek.com", vendor="Unknown", status="discovered", provisional_risk_tier="HIGH", metadata_json={"devices": ["MKT-LAPTOP-007"]}, last_seen_at=NOW))
        db.add(DiscoveryApplication(tenant_id=tid, tool_key="openai_chatgpt", tool_name="openai_chatgpt", vendor="OpenAI", status="discovered", provisional_risk_tier="HIGH", metadata_json={"display_name": "OpenAI ChatGPT"}, last_seen_at=NOW))
        db.add(DiscoveryApplication(tenant_id=tid, tool_key="chatgpt_com", tool_name="chatgpt.com", vendor="OpenAI", status="discovered", provisional_risk_tier="HIGH", metadata_json={}, last_seen_at=NOW))
        db.commit()
    run = run_scan(env, owner["h"])
    apps = check(run, "shadow.apps")
    assert sorted(i["key"] for i in apps["items"]) == ["deepseek_chat", "openai_chatgpt"]
    assert apps["summary"].startswith("2 AI apps seen")
    deepseek = next(i for i in apps["items"] if i["key"] == "deepseek_chat")
    assert deepseek["label"] == "DeepSeek" and "chat.deepseek.com" in deepseek["domains"]
    assert {"action": "block_app", "target": "deepseek_chat", "label": "Block DeepSeek"} in apps["fixes"]

    body = {"checkId": "shadow.apps", "action": "block_app", "target": "deepseek_chat"}
    applied = apply_fix(env, run["id"], owner["h"], body)
    assert applied.status_code == 201, applied.text
    with env["db"]() as db:
        records = db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tid)).all()
        rows = {a.tool_key: a.status for a in records}
        assert rows == {"deepseek_chat": "blocked", "openai_chatgpt": "discovered", "chatgpt_com": "discovered"}
        deepseek_row = next(a for a in records if a.tool_key == "deepseek_chat")
        assert "chat.deepseek.com" in deepseek_row.metadata_json["observed_domains"]
        assert deepseek_row.metadata_json["merged_records"][0]["tool_key"] == "chat_deepseek_com"
        assert "chat.deepseek.com" in build_extension_policy_sync(db, tenant_id=tid).blocked_domains
    # Hawk AI's own plumbing (a drift alert's finding names ai_tool "monitoring_signal_ingest") is never a shadow AI app.
    with env["db"]() as db:
        db.add(DiscoveryApplication(tenant_id=tid, tool_key="monitoring_signal_ingest", tool_name="monitoring_signal_ingest", vendor="Unknown", status="monitoring", metadata_json={"source": "finding"}, last_seen_at=NOW))
        db.commit()
    rescan = check(run_scan(env, owner["h"]), "shadow.apps")
    assert "monitoring_signal_ingest" not in {i["key"] for i in rescan["items"]}
    assert next(i for i in rescan["items"] if i["key"] == "deepseek_chat")["decision"] == "blocked"
    assert len(rescan["items"]) == 2


def test_a_risk_estimate_alone_never_blocks_a_site_in_the_extension(env):
    """One blocked prompt with a card number raises the app's risk tier to CRITICAL; that must not put claude.ai in the
    extension's critical (blocked outright) domains while the app is still only discovered. A block does, and so does a
    governance classification (PROHIBITED)."""

    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    with env["db"]() as db:
        db.add(DiscoveryApplication(tenant_id=tid, tool_key="claude_ai", tool_name="claude.ai", vendor="Anthropic", status="discovered", provisional_risk_tier="CRITICAL", metadata_json={}, last_seen_at=NOW))
        db.add(DiscoveryApplication(tenant_id=tid, tool_key="chat_deepseek_com", tool_name="chat.deepseek.com", vendor="DeepSeek", status="blocked", provisional_risk_tier="HIGH", metadata_json={}, last_seen_at=NOW))
        db.add(DiscoveryApplication(tenant_id=tid, tool_key="banned_ai_example", tool_name="banned-ai.example", vendor="Example", status="discovered", provisional_risk_tier="PROHIBITED", metadata_json={}, last_seen_at=NOW))
        db.commit()
        sync = build_extension_policy_sync(db, tenant_id=tid)
    assert "claude.ai" not in sync.critical_domains and "claude.ai" not in sync.blocked_domains
    assert "claude.ai" in sync.warn_domains
    assert "chat.deepseek.com" in sync.blocked_domains and "chat.deepseek.com" in sync.critical_domains
    assert "banned-ai.example" in sync.critical_domains
    # Every customer's extension gets the default keywords: no project code name from a demo or test among them.
    assert not any("aurora" in keyword.lower() for keyword in sync.interaction_rules["blocked_keywords"])


# --- Approve from QuickScan, the preview id, plain-language previews ---------------------------------------------------


#: Internal names a person confirming a fix must never be shown (field names, settings keys, sync lists).
INTERNAL_WORDING = re.compile(r"\b[a-z0-9]+(?:_[a-z0-9]+)+\b|interaction_rules|sensitive_patterns|guardian")


def test_approve_an_app_from_quickscan_is_the_discovery_decision_the_extension_honours(env):
    """Approve on QuickScan is Approve on the Discovery page: the app's one discovery record becomes approved (with its
    AI system registered and an approval request opened), the extension's policy sync allows its sites, and the
    Shadow AI check counts the app as decided."""

    from app.db.models.ai_system import AISystem
    from app.services import ai_system_approval_service as approvals

    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    seed_exposure(env, tid)
    first = run_scan(env, owner["h"])
    apps = check(first, "shadow.apps")
    assert apps["status"] == "fail"
    offers = [f for f in apps["fixes"] if f["target"] == "deepseek_chat"]
    assert [f["action"] for f in offers] == ["approve_app", "warn_app", "block_app"]
    assert offers[0]["label"] == "Approve DeepSeek"

    body = {"checkId": "shadow.apps", "action": "approve_app", "target": "deepseek_chat"}
    preview = env["client"].post(f"/quickscan/runs/{first['id']}/fixes/preview", headers=owner["h"], json=body).json()
    assert preview["mutates"] is True and preview["confirmRequired"] is True and preview["mayApply"] is True
    assert preview["label"] == "Approve DeepSeek" and preview["previewId"] and preview["expiresAt"]
    assert preview["extensionSync"] == {"approved_domains": ["chat.deepseek.com", "deepseek.com"]}
    text = " ".join(preview["changes"])
    assert "approved" in text and "Discovery page" in text and "chat.deepseek.com and deepseek.com" in text
    assert "high risk" in text and "personal accounts" in text
    assert not INTERNAL_WORDING.search(text), text
    with env["db"]() as db:
        assert db.scalar(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tid)).status == "discovered"

    applied = env["client"].post(f"/quickscan/runs/{first['id']}/fixes", headers=owner["h"], json={**body, "confirm": True, "previewId": preview["previewId"]})
    assert applied.status_code == 201, applied.text
    outcome = applied.json()["outcome"]
    assert outcome["status"] == "approved" and outcome["aiSystemId"] and outcome["approvalRequestId"]
    assert outcome["changes"] == preview["changes"]
    assert applied.json()["params"]["previewId"] == preview["previewId"]

    with env["db"]() as db:
        rows = db.scalars(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tid)).all()
        assert [(r.tool_key, r.status) for r in rows] == [("deepseek_chat", "approved")]
        system = db.get(AISystem, outcome["aiSystemId"])
        assert system is not None and system.metadata_json["discovery_application_id"] == rows[0].id
        assert approvals.pending_request_for(db, tid, system.id).id == outcome["approvalRequestId"]
        sync = build_extension_policy_sync(db, tenant_id=tid)
        assert {"chat.deepseek.com", "deepseek.com"} <= set(sync.approved_domains)
        assert "chat.deepseek.com" not in sync.warn_domains and "chat.deepseek.com" not in sync.blocked_domains
        audit = db.scalar(select(AuditLog).where(AuditLog.tenant_id == tid, AuditLog.action == "quickscan.fix.applied"))
        assert audit.payload["fix_action"] == "approve_app" and audit.payload["preview_id"] == preview["previewId"]
        assert db.scalar(select(AuditLog).where(AuditLog.tenant_id == tid, AuditLog.action == "discovery.application.promote")) is not None

    # The Discovery page shows the same record, approved.
    listed = env["client"].get("/discovery/applications", headers=owner["h"]).json()["items"]
    assert [(i["tool_key"], i["status"]) for i in listed] == [("deepseek_chat", "approved")]

    second = run_scan(env, owner["h"])
    after = check(second, "shadow.apps")
    assert after["status"] == "pass" and after["evidence"]["uncontrolled"] == 0
    assert next(i for i in after["items"] if i["key"] == "deepseek_chat")["decision"] == "approved"
    assert not after["fixes"]
    assert second["pillars"]["shadow"]["score"] > first["pillars"]["shadow"]["score"]


def test_a_fix_needs_its_own_fresh_unused_preview(env):
    owner = member(env, "owner@acme.test")
    tid = owner["tenant"]
    seed_exposure(env, tid)
    run = run_scan(env, owner["h"])
    url = f"/quickscan/runs/{run['id']}/fixes"
    block = {"checkId": "shadow.apps", "action": "block_app", "target": "deepseek_chat"}
    warn = {"checkId": "shadow.apps", "action": "warn_app", "target": "deepseek_chat"}
    preview = env["client"].post(f"{url}/preview", headers=owner["h"], json=block).json()
    warn_preview = env["client"].post(f"{url}/preview", headers=owner["h"], json=warn).json()

    # No preview id, an unknown one, or the preview of another fix: refused, nothing changes.
    missing = env["client"].post(url, headers=owner["h"], json={**block, "confirm": True})
    assert missing.status_code == 400 and "preview" in missing.json()["error"].lower()
    assert env["client"].post(url, headers=owner["h"], json={**block, "confirm": True, "previewId": "nope"}).status_code == 409
    assert env["client"].post(url, headers=owner["h"], json={**block, "confirm": True, "previewId": warn_preview["previewId"]}).status_code == 409
    # Confirmation is still required with a preview.
    assert env["client"].post(url, headers=owner["h"], json={**block, "previewId": preview["previewId"]}).status_code == 400
    # Another tenant cannot use this tenant's preview (nor see the run).
    bob = member(env, "bob@globex.test", slug="globex")
    assert env["client"].post(url, headers=bob["h"], json={**block, "confirm": True, "previewId": preview["previewId"]}).status_code == 404

    # An expired preview (older than 15 minutes) is refused.
    with env["db"]() as db:
        row = db.get(qs.QuickScanFixPreview, preview["previewId"])
        assert row.used_at is None and row.changes == preview["changes"]
        row.expires_at = NOW - dt.timedelta(minutes=1)
        db.commit()
    expired = env["client"].post(url, headers=owner["h"], json={**block, "confirm": True, "previewId": preview["previewId"]})
    assert expired.status_code == 409 and "expired" in expired.json()["error"]
    with env["db"]() as db:
        assert db.scalar(select(DiscoveryApplication).where(DiscoveryApplication.tenant_id == tid)).status == "discovered"
        assert db.scalars(select(QuickScanFix).where(QuickScanFix.tenant_id == tid)).all() == []

    # A fresh preview works once; using it again is refused.
    fresh = env["client"].post(f"{url}/preview", headers=owner["h"], json=block).json()
    first_use = env["client"].post(url, headers=owner["h"], json={**block, "confirm": True, "previewId": fresh["previewId"]})
    assert first_use.status_code == 201, first_use.text
    again = env["client"].post(url, headers=owner["h"], json={**block, "confirm": True, "previewId": fresh["previewId"]})
    assert again.status_code == 409 and "used" in again.json()["error"]
    with env["db"]() as db:
        used = db.get(qs.QuickScanFixPreview, fresh["previewId"])
        assert used.used_at is not None and used.fix_id == first_use.json()["id"]
        assert len(db.scalars(select(QuickScanFix).where(QuickScanFix.tenant_id == tid)).all()) == 1

    # Guidance has nothing to confirm and stores no preview.
    guidance = env["client"].post(f"{url}/preview", headers=owner["h"], json={"checkId": "browser.coverage", "action": "show_deploy", "target": "all"}).json()
    assert guidance["previewId"] is None


def test_previews_are_plain_language(env):
    """What a person confirms names apps, sites and kinds of data, never internal field or setting names (the
    rehearsal showed interaction_rules.sensitive_patterns)."""

    owner = member(env, "owner@acme.test")
    seed_exposure(env, owner["tenant"])
    run = run_scan(env, owner["h"])
    bodies = [
        {"checkId": "shadow.apps", "action": "approve_app", "target": "deepseek_chat"},
        {"checkId": "shadow.apps", "action": "warn_app", "target": "deepseek_chat"},
        {"checkId": "shadow.apps", "action": "block_app", "target": "deepseek_chat"},
        {"checkId": "data.sensitive", "action": "enforce_dlp", "target": "credit_card", "mode": "block"},
        {"checkId": "data.sensitive", "action": "enforce_dlp", "target": "credit_card", "mode": "redact"},
        {"checkId": "policy.posture", "action": "enable_baseline_policy", "target": "baseline"},
        {"checkId": "browser.coverage", "action": "show_deploy", "target": "all"},
    ]
    for body in bodies:
        preview = env["client"].post(f"/quickscan/runs/{run['id']}/fixes/preview", headers=owner["h"], json=body)
        assert preview.status_code == 200, (body, preview.text)
        lines = [*preview.json()["changes"], *preview.json()["instructions"]]
        assert lines, body
        for line in lines:
            assert not INTERNAL_WORDING.search(line), (body["action"], line)
    dlp = env["client"].post(f"/quickscan/runs/{run['id']}/fixes/preview", headers=owner["h"], json=bodies[3]).json()
    assert any("payment card numbers" in line for line in dlp["changes"])
