"""The private access gate (HK-00.03.83, app/services/private_gate.py, app/api/routers/private_gate.py)."""

from __future__ import annotations

import time
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.api.routers import private_gate as gate_router
from app.core.config import settings
from app.core.security import create_access_token, create_endpoint_access_token
from app.db.models.audit import AuditLog
from app.db.models.tenant import Tenant
from app.db.session import Base, get_db
from app.main import app
from app.services import https_proxy, private_gate, user_activity

PASSWORD = "Correct-Horse-Battery-9"
BROWSER = {"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Chrome/140.0 Safari/605.1.15"}


def _reset_limits() -> None:
    for window in (gate_router.SETUP_ATTEMPTS, gate_router.NEW_REQUESTS, gate_router.PAGE_LOADS, gate_router.EMAILS):
        window.hits.clear()


@pytest.fixture()
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'gate.sqlite3'}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(user_activity, "session_factory", factory)
    monkeypatch.setattr(gate_router, "session_factory", factory)
    monkeypatch.setattr(settings, "hawk_data_dir", str(tmp_path / "data"))
    monkeypatch.setenv("HAWK_PRIVATE_GATE", "on")
    private_gate._cache.update(mtime=None, state=None)
    private_gate._key_cache.clear()
    _reset_limits()
    admin_client = TestClient(app, base_url="https://testserver")
    response = admin_client.post("/auth/register", json={"email": "owner@acme.example", "password": PASSWORD, "full_name": "Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    admin = {"token": body["access_token"], "tenant": body["tenants"][0]["id"], "user": body["user"]["id"]}
    try:
        yield {"db": factory, "admin": admin, "client": admin_client}
    finally:
        admin_client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _h(env) -> dict[str, str]:
    return {"Authorization": f"Bearer {env['admin']['token']}", "X-Tenant-ID": env["admin"]["tenant"]}


def _browser() -> TestClient:
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


def _check(client: TestClient, uri: str = "/dashboard", *, method: str = "GET", accept: str = "text/html", headers: dict[str, str] | None = None):
    return client.get("/private-gate/check", headers={"X-Forwarded-Uri": uri, "X-Forwarded-Method": method, "Accept": accept, **(headers or {})})


def _audit_actions(env) -> list[str]:
    with env["db"]() as db:
        return [row.action for row in db.scalars(select(AuditLog).where(AuditLog.action.like("private_gate.%"))).all()]


# ---- The proxy's question ---------------------------------------------------------------------------------------------


def test_gate_off_lets_everything_through(env, monkeypatch) -> None:
    monkeypatch.setenv("HAWK_PRIVATE_GATE", "off")
    assert _check(_browser()).status_code == 200


def test_unapproved_page_load_is_sent_to_the_gate_page_and_other_requests_get_401(env) -> None:
    browser = _browser()
    page = _check(browser)
    assert page.status_code == 302 and page.headers["location"] == "/__gate/"
    api = _check(browser, "/api/auth/me", accept="application/json")
    assert api.status_code == 401
    asset = _check(browser, "/_next/static/chunk.js", accept="*/*")
    assert asset.status_code == 401


def test_the_gate_page_shows_a_request_code_without_naming_the_product(env) -> None:
    browser = _browser()
    page = browser.get("/private-gate/ui/", headers=BROWSER)
    assert page.status_code == 200
    text = page.text
    assert "Hawk" not in text and "hawk" not in text.lower().replace("hk_gate", "")
    assert "noindex" in text and page.headers["x-robots-tag"].startswith("noindex")
    assert "<script" not in text.lower()
    assert private_gate.REQUEST_COOKIE in page.headers.get("set-cookie", "")
    pending = private_gate.list_pending()
    assert len(pending) == 1 and pending[0]["code"] in text and len(pending[0]["code"].replace("-", "")) >= 8
    # Reloading keeps the same request.
    again = browser.get("/private-gate/ui/", headers=BROWSER)
    assert len(private_gate.list_pending()) == 1 and pending[0]["code"] in again.text


# ---- The setup code ---------------------------------------------------------------------------------------------------


def test_setup_code_approves_one_device_once(env) -> None:
    code = private_gate.ensure_setup_code()
    assert code and private_gate.setup_code_file().read_text().strip() == code
    browser = _browser()
    response = browser.post("/private-gate/ui/setup", data={"code": code.lower().replace("-", " ")}, headers=BROWSER)
    assert response.status_code == 303 and response.headers["location"] == "/"
    cookie = response.cookies.get(private_gate.DEVICE_COOKIE)
    assert cookie
    set_cookie = response.headers["set-cookie"].lower()
    assert "httponly" in set_cookie and "secure" in set_cookie and "samesite=lax" in set_cookie and "path=/" in set_cookie
    assert _check(browser).status_code == 200
    # Single use: the code is gone, its file too, and a second browser cannot use it.
    assert not private_gate.setup_code_file().exists()
    other = _browser()
    refused = other.post("/private-gate/ui/setup", data={"code": code}, headers=BROWSER)
    assert refused.status_code == 403 and _check(other).status_code == 302
    assert private_gate.ensure_setup_code() is None  # a device is approved: no new code at start-up
    assert "private_gate.device.approved" in _audit_actions(env)


def test_setup_code_expires_after_24_hours(env, monkeypatch) -> None:
    code = private_gate.new_setup_code()
    real = time.time
    monkeypatch.setattr(private_gate, "_now", lambda: real() + private_gate.SETUP_CODE_LIFETIME_SECONDS + 1)
    response = _browser().post("/private-gate/ui/setup", data={"code": code}, headers=BROWSER)
    assert response.status_code == 403
    assert private_gate.current_setup_code() is None


def test_wrong_setup_codes_lock_and_then_burn_the_code(env, monkeypatch) -> None:
    code = private_gate.new_setup_code()
    monkeypatch.setattr(gate_router.SETUP_ATTEMPTS, "limit", 1000)
    browser = _browser()
    for _ in range(private_gate.LOCK_AFTER_FAILURES):
        assert browser.post("/private-gate/ui/setup", data={"code": "AAAA-BBBB-CCCC"}).status_code == 403
    # Locked: even the right code waits.
    assert browser.post("/private-gate/ui/setup", data={"code": code}).status_code == 429
    real = time.time
    offset = [0.0]
    monkeypatch.setattr(private_gate, "_now", lambda: real() + offset[0])
    for _ in range(private_gate.BURN_AFTER_FAILURES):
        offset[0] += private_gate.LOCK_SECONDS + 1
        browser.post("/private-gate/ui/setup", data={"code": "AAAA-BBBB-CCCC"})
    offset[0] += private_gate.LOCK_SECONDS + 1
    burned = browser.post("/private-gate/ui/setup", data={"code": code})
    assert burned.status_code == 403 and "no longer works" in burned.text
    assert "private_gate.setup_code.refused" in _audit_actions(env)


def test_setup_attempts_are_rate_limited_per_address(env) -> None:
    private_gate.new_setup_code()
    browser = _browser()
    statuses = [browser.post("/private-gate/ui/setup", data={"code": "WRONG"}).status_code for _ in range(12)]
    assert statuses[-1] == 429


# ---- Approving other devices --------------------------------------------------------------------------------------------


def _approved_admin_browser(env) -> TestClient:
    code = private_gate.ensure_setup_code() or private_gate.new_setup_code()
    browser = _browser()
    assert browser.post("/private-gate/ui/setup", data={"code": code}, headers=BROWSER).status_code == 303
    return browser


def test_an_administrator_approves_a_new_device_by_its_code(env) -> None:
    _approved_admin_browser(env)
    newcomer = _browser()
    newcomer.get("/private-gate/ui/", headers=BROWSER)
    view = env["client"].get("/settings/private-access", headers=_h(env)).json()
    assert view["enabled"] is True and len(view["pending"]) == 1 and len(view["devices"]) == 1
    request_id = view["pending"][0]["id"]
    assert env["client"].post(f"/settings/private-access/requests/{request_id}/approve", headers=_h(env)).json()["status"] == "approved"
    landed = newcomer.get("/private-gate/ui/", headers=BROWSER)
    assert landed.status_code == 303 and landed.cookies.get(private_gate.DEVICE_COOKIE)
    assert _check(newcomer).status_code == 200
    assert len(env["client"].get("/settings/private-access", headers=_h(env)).json()["devices"]) == 2
    # Deciding twice is refused.
    assert env["client"].post(f"/settings/private-access/requests/{request_id}/deny", headers=_h(env)).status_code == 404


def test_a_denied_device_stays_out(env) -> None:
    newcomer = _browser()
    newcomer.get("/private-gate/ui/", headers=BROWSER)
    request_id = private_gate.list_pending()[0]["id"]
    assert env["client"].post(f"/settings/private-access/requests/{request_id}/deny", headers=_h(env)).json()["status"] == "denied"
    page = newcomer.get("/private-gate/ui/", headers=BROWSER)
    assert page.status_code == 403 and "not approved" in page.text
    assert _check(newcomer).status_code == 302
    assert "private_gate.request.denied" in _audit_actions(env)


def test_revoke_rename_and_revoke_all(env) -> None:
    browser = _approved_admin_browser(env)
    device_id = private_gate.list_devices()[0]["id"]
    renamed = env["client"].patch(f"/settings/private-access/devices/{device_id}", json={"name": "My laptop"}, headers=_h(env))
    assert renamed.json()["name"] == "My laptop"
    assert env["client"].post(f"/settings/private-access/devices/{device_id}/revoke", headers=_h(env)).json()["status"] == "revoked"
    assert _check(browser).status_code == 302  # its cookie stops working at once
    # revoke-all keeps the device asking.
    second = _approved_admin_browser(env)
    third = _approved_admin_browser(env)
    response = second.post("/settings/private-access/devices/revoke-all", json={}, headers=_h(env))
    assert response.json()["revoked"] == 1
    assert _check(second).status_code == 200 and _check(third).status_code == 302
    actions = _audit_actions(env)
    assert {"private_gate.device.revoked", "private_gate.device.revoked_all", "private_gate.device.renamed"} <= set(actions)


def test_settings_are_for_installation_administrators_only(env) -> None:
    other = TestClient(app, base_url="https://testserver")
    response = other.post("/auth/register", json={"email": "member@beta.example", "password": PASSWORD, "full_name": "Beta"})
    body = response.json()
    headers = {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}
    with env["db"]() as db:  # the first tenant made is the installation's: make the owner's clearly first
        db.get(Tenant, env["admin"]["tenant"]).created_at = datetime(2020, 1, 1, tzinfo=UTC)
        db.commit()
    assert other.get("/settings/private-access", headers=headers).status_code == 403
    assert other.post("/settings/private-access/rotate-key", headers=headers).status_code == 403


def test_rotating_the_key_keeps_the_administrators_device(env) -> None:
    admin_browser = _approved_admin_browser(env)
    other = _approved_admin_browser(env)
    response = admin_browser.post("/settings/private-access/rotate-key", headers=_h(env))
    assert response.json()["this_device_kept"] is True
    assert _check(admin_browser).status_code == 200
    assert _check(other).status_code == 302


# ---- The cookie -------------------------------------------------------------------------------------------------------


def test_a_tampered_or_expired_cookie_is_refused(env, monkeypatch) -> None:
    browser = _approved_admin_browser(env)
    value = browser.cookies.get(private_gate.DEVICE_COOKIE)
    body, _, signature = value.partition(".")
    tampered = f"{body}.{signature[:-2]}AA"
    assert private_gate.device_from_cookie(tampered) is None
    forged = private_gate.device_cookie_value("someone-else", expires_at=time.time() + 3600, key=b"x" * 32)
    assert private_gate.device_from_cookie(forged) is None
    assert private_gate.device_from_cookie(value) is not None
    real = time.time
    monkeypatch.setattr(private_gate, "_now", lambda: real() + private_gate.DEVICE_LIFETIME_SECONDS + 10)
    assert private_gate.device_from_cookie(value) is None


# ---- Machines -----------------------------------------------------------------------------------------------------------


def test_machines_pass_only_with_a_valid_credential(env) -> None:
    machine = _browser()
    assert _check(machine, "/api/gateway/llm/intercept", method="POST", accept="application/json").status_code == 401
    bogus = {"Authorization": "Bearer not.a.token"}
    assert _check(machine, "/api/auth/me", accept="application/json", headers=bogus).status_code == 401
    token = create_access_token(env["admin"]["user"], env["admin"]["tenant"])
    assert _check(machine, "/api/auth/me", accept="application/json", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    # A valid token on a path outside the API does not open the console.
    assert _check(machine, "/dashboard", headers={"Authorization": f"Bearer {token}"}).status_code == 302
    endpoint_token = create_endpoint_access_token("id1", tenant_id=env["admin"]["tenant"], endpoint_id="ep1", scopes=[], key_thumbprint="x")
    assert _check(machine, "/api/endpoint-agent/heartbeat", method="POST", accept="application/json", headers={"Authorization": f"DPoP {endpoint_token}"}).status_code == 200
    assert _check(machine, "/api/extension/policy", accept="application/json", headers={"X-Hawk-Device-Token": "hkd_unknown"}).status_code == 401
    assert _check(machine, "/api/v1/chat/completions", method="POST", accept="application/json", headers={"Authorization": "Bearer hk_app_unknown"}).status_code == 401


def test_enrolment_routes_pass_only_while_a_window_is_open(env) -> None:
    machine = _browser()
    assert _check(machine, "/api/extension/enroll", method="POST", accept="application/json").status_code == 401
    assert env["client"].post("/settings/private-access/enrolment", json={"minutes": 60}, headers=_h(env)).json()["enrolment_open_until"]
    assert _check(machine, "/api/extension/enroll", method="POST", accept="application/json").status_code == 200
    assert _check(machine, "/api/auth/me", accept="application/json").status_code == 401  # only the enrolment routes
    env["client"].post("/settings/private-access/enrolment", json={"minutes": 0}, headers=_h(env))
    assert _check(machine, "/api/extension/enroll", method="POST", accept="application/json").status_code == 401
    assert "private_gate.enrolment_window" in _audit_actions(env)


def test_the_gate_answers_even_without_a_licence(env, monkeypatch) -> None:
    from app.services import activation_service

    monkeypatch.setattr(activation_service, "licence_active", lambda now=None: False)
    assert _check(_browser()).status_code == 302
    assert _browser().get("/private-gate/ui/", headers=BROWSER).status_code == 200


# ---- Email approval -------------------------------------------------------------------------------------------------------


def test_an_email_link_approves_after_a_confirmation_once(env) -> None:
    newcomer = _browser()
    newcomer.get("/private-gate/ui/", headers=BROWSER)
    token = private_gate.email_link_for(private_gate.list_pending()[0]["id"])
    confirm = _browser().get(f"/private-gate/ui/approve?t={token}")
    assert confirm.status_code == 200 and "method=\"post\"" in confirm.text  # opening the link approves nothing
    assert private_gate.list_pending()  # still pending
    assert _browser().post("/private-gate/ui/approve", data={"t": token}).status_code == 200
    assert newcomer.get("/private-gate/ui/", headers=BROWSER).status_code == 303
    assert _browser().post("/private-gate/ui/approve", data={"t": token}).status_code == 403  # single use


# ---- Start-up, CLI and the proxy ----------------------------------------------------------------------------------------


def test_start_up_prints_the_setup_code_in_a_banner(env) -> None:
    lines: list[str] = []
    code = private_gate.announce(lines.append, command="python -m app.cli.private_gate new-setup-code")
    assert code and any(code in line for line in lines)
    assert sum(1 for line in lines if line == "=" * 64) == 2
    # Several processes print the same code.
    again: list[str] = []
    assert private_gate.announce(again.append, command="x") == code


def test_cli_new_setup_code_and_devices(env, capsys) -> None:
    from app.cli import private_gate as cli

    assert cli.main(["new-setup-code"]) == 0
    printed = capsys.readouterr().out
    assert private_gate.current_setup_code() in printed
    assert cli.main(["devices"]) == 0
    assert cli.main(["nonsense"]) == 2


def test_the_proxy_puts_every_request_but_the_gate_page_to_the_check() -> None:
    text = https_proxy.render_caddyfile(mode="http", cert_file=None, key_file=None, private_gate=True)
    assert "forward_auth @hawk_gated api:8000" in text and "uri /private-gate/check" in text
    assert "@hawk_gated not path /__gate/* /.well-known/acme-challenge/*" in text
    assert "uri replace /__gate/ /private-gate/ui/ 1" in text
    # The health check (8081) is its own server, never behind the gate.
    health = text.split("http://:8081 {", 1)[1]
    assert "forward_auth" not in health
    off = https_proxy.render_caddyfile(mode="http", cert_file=None, key_file=None)
    assert "forward_auth" not in off and "__gate" not in off


def test_proxy_config_reads_the_gate_from_the_environment() -> None:
    assert https_proxy.ProxyConfig.from_env({"HAWK_PROXY_DIR": "/x", "HAWK_PRIVATE_GATE": "on"}).private_gate is True
    assert https_proxy.ProxyConfig.from_env({"HAWK_PROXY_DIR": "/x"}).private_gate is False


def test_caddy_accepts_the_gated_configuration(tmp_path) -> None:
    """Caddy itself parses the gated configuration, in every mode (skipped where Caddy is not installed)."""

    import json
    import shutil
    import subprocess

    caddy = shutil.which("caddy")
    if not caddy:
        pytest.skip("caddy is not installed here")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_text("x")
    key.write_text("x")
    for mode in ("http", "both", "https"):
        path = tmp_path / f"Caddyfile-{mode}"
        path.write_text(https_proxy.render_caddyfile(mode=mode, cert_file=str(cert), key_file=str(key), private_gate=True))
        result = subprocess.run([caddy, "adapt", "--config", str(path), "--adapter", "caddyfile"], capture_output=True, text=True, timeout=60, check=False)
        assert result.returncode == 0, result.stderr
        adapted = json.loads(result.stdout)
        handlers = json.dumps(adapted)
        assert "/private-gate/check" in handlers
