"""The private access gate (HK-00.03.83, app/services/private_gate.py, app/api/routers/private_gate.py).

The proxy in front of it is exercised for real (Caddy) in tests/test_private_gate_caddy.py.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from datetime import UTC, datetime, timedelta

import pytest
from app.api.routers import private_gate as gate_router
from app.core.config import settings
from app.core.security import (
    create_access_token,
    create_endpoint_access_token,
    create_token,
)
from app.db.models.audit import AuditLog
from app.db.models.tenant import Tenant
from app.db.models.user import User
from app.db.session import Base, get_db
from app.main import app
from app.services import backup_archive, https_proxy, private_gate, user_activity
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

PASSWORD = "Correct-Horse-Battery-9"
BROWSER = {"user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 Chrome/140.0 Safari/605.1.15"}

#: Paths that mean one thing to the gate and another to the proxy or the API: none of them may pass on anything but a
#: device cookie (review H1).
TRAVERSALS = [
    "/api/mcp/executive/../../settings/private-access",
    "/api/mcp/executive/%2e%2e/%2e%2e/settings/private-access",
    "/api/mcp/executive/%2E%2E/%2E%2E/settings/private-access",
    "/api/mcp/executive/.%2e/.%2e/settings/private-access",
    "/api/mcp/executive/../../../",
    "/api/mcp/executive/register/../../../settings",
    "/api/mcp/executive%2fregister",
    "/api/mcp/executive%2Fregister",
    "/api/mcp/executive/register%5c..%5c..%5csettings",
    "/api/mcp/executive\\register",
    "/api//mcp/executive/register",
    "/api/./mcp/executive/register",
    "/api/mcp/executive/register/.",
    "/api/mcp/executive/register%00",
    "/api/extension/enroll/..%2f..%2fsettings",
]


def _reset_limits() -> None:
    for window in (gate_router.SETUP_ATTEMPTS, gate_router.NEW_REQUESTS, gate_router.PAGE_LOADS, gate_router.EMAILS, gate_router.BAD_CREDENTIALS):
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
    monkeypatch.delenv("HAWK_PROXY_DIR", raising=False)
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    private_gate._cache.update(mtime=None, state=None)
    private_gate._key_cache.clear()
    _reset_limits()
    admin_client = TestClient(app, base_url="https://testserver")
    response = admin_client.post("/auth/register", json={"email": "owner@acme.example", "password": PASSWORD, "full_name": "Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    admin = {"token": body["access_token"], "tenant": body["tenants"][0]["id"], "user": body["user"]["id"]}
    with factory() as db:  # the first tenant made is the installation's: make the owner's clearly first
        db.get(Tenant, admin["tenant"]).created_at = datetime(2020, 1, 1, tzinfo=UTC)
        db.commit()
    try:
        yield {"db": factory, "admin": admin, "client": admin_client}
    finally:
        admin_client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _approve(client: TestClient, name: str = "test device") -> str:
    """Give this client an approved device's cookie (as the setup code or an administrator would)."""

    with private_gate.changing() as state:
        device_id, device = private_gate._new_device(state, name=name, user_agent="pytest", ip="testclient", approved_by="test")
    client.cookies.set(private_gate.DEVICE_COOKIE, private_gate.device_cookie_value(device_id, expires_at=device["expires_at"]))
    return device_id


def _h(env) -> dict[str, str]:
    """The administrator's headers; the administrator's client is on an approved device."""

    if not env["client"].cookies.get(private_gate.DEVICE_COOKIE):
        _approve(env["client"], "administrator's laptop")
    return {"Authorization": f"Bearer {env['admin']['token']}", "X-Tenant-ID": env["admin"]["tenant"]}


def _browser() -> TestClient:
    return TestClient(app, base_url="https://testserver", follow_redirects=False)


def _check(client: TestClient, uri: str = "/dashboard", *, method: str = "GET", accept: str = "text/html", headers: dict[str, str] | None = None):
    return client.get("/private-gate/check", headers={"X-Forwarded-Uri": uri, "X-Forwarded-Method": method, "Accept": accept, **(headers or {})})


def _audit_actions(env) -> list[str]:
    with env["db"]() as db:
        return [row.action for row in db.scalars(select(AuditLog).where(AuditLog.action.like("private_gate.%"))).all()]


# ---- The setting ------------------------------------------------------------------------------------------------------


def test_gate_off_lets_everything_through(env, monkeypatch) -> None:
    monkeypatch.setenv("HAWK_PRIVATE_GATE", "off")
    assert _check(_browser()).status_code == 200


@pytest.mark.parametrize("value", ["@@PRIVATE_GATE@@", "onn", "enabled", "of", "2", "private"])
def test_a_value_neither_on_nor_off_fails_closed_and_stops_the_start(env, monkeypatch, value) -> None:
    monkeypatch.setenv("HAWK_PRIVATE_GATE", value)
    with pytest.raises(private_gate.GateConfigError):
        private_gate.setting()
    assert private_gate.enabled() is True  # closed, never open
    assert _check(_browser()).status_code == 302
    with pytest.raises(private_gate.GateConfigError):
        https_proxy.ProxyConfig.from_env({"HAWK_PROXY_DIR": "/x", "HAWK_PRIVATE_GATE": value})
    from app import main

    with pytest.raises(private_gate.GateConfigError):
        main._prepare_access_at_start()
    assert gate_router.enforcement({"HAWK_PRIVATE_GATE": value}) == "misconfigured"


@pytest.mark.parametrize("value, on", [("on", True), ("ON", True), ("true", True), ("1", True), ("off", False), ("", False), ("no", False)])
def test_on_and_off_values(value, on) -> None:
    assert private_gate.setting({"HAWK_PRIVATE_GATE": value}) is on


def test_status_says_on_only_when_the_proxy_really_asks_the_check(tmp_path) -> None:
    assert gate_router.enforcement({"HAWK_PRIVATE_GATE": "off"}) == "off"
    assert gate_router.enforcement({"HAWK_PRIVATE_GATE": "on"}) == "not_enforced"  # no proxy folder
    proxy_dir = tmp_path / "proxy"
    proxy_dir.mkdir()
    (proxy_dir / https_proxy.CADDYFILE).write_text(https_proxy.render_caddyfile(mode="http", cert_file=None, key_file=None))
    assert gate_router.enforcement({"HAWK_PRIVATE_GATE": "on", "HAWK_PROXY_DIR": str(proxy_dir)}) == "not_enforced"
    (proxy_dir / https_proxy.CADDYFILE).write_text(https_proxy.render_caddyfile(mode="http", cert_file=None, key_file=None, private_gate=True))
    assert gate_router.enforcement({"HAWK_PRIVATE_GATE": "on", "HAWK_PROXY_DIR": str(proxy_dir)}) == "on"
    assert gate_router.enforcement({"HAWK_PRIVATE_GATE": "on", "KUBERNETES_SERVICE_HOST": "10.0.0.1"}) == "not_supported"


# ---- The proxy's question ---------------------------------------------------------------------------------------------


def test_unapproved_requests_get_the_gate_page_or_a_bare_401(env) -> None:
    browser = _browser()
    page = _check(browser)
    assert page.status_code == 302 and page.headers["location"] == "/__gate/"
    for uri, accept in (("/api/auth/me", "application/json"), ("/_next/static/chunk.js", "*/*")):
        response = _check(browser, uri, accept=accept)
        assert response.status_code == 401 and response.text == "Unauthorized"


def test_the_gate_page_shows_a_request_code_without_naming_the_product(env) -> None:
    browser = _browser()
    page = browser.get("/private-gate/ui/", headers=BROWSER)
    assert page.status_code == 200
    text = page.text
    assert "hawk" not in text.lower().replace("hk_gate", "")
    assert "noindex" in text and page.headers["x-robots-tag"].startswith("noindex")
    assert "<script" not in text.lower()
    assert private_gate.REQUEST_COOKIE in page.headers.get("set-cookie", "")
    pending = private_gate.list_pending()
    assert len(pending) == 1 and pending[0]["code"] in text and len(pending[0]["code"].replace("-", "")) >= 8
    again = browser.get("/private-gate/ui/", headers=BROWSER)
    assert len(private_gate.list_pending()) == 1 and pending[0]["code"] in again.text


@pytest.mark.parametrize("uri", TRAVERSALS)
def test_no_crafted_path_passes_even_with_the_enrolment_window_open(env, uri) -> None:
    private_gate.open_enrolment(3600)
    assert private_gate.canonical_path(uri) is None
    for method in ("GET", "POST"):
        response = _check(_browser(), uri, method=method, accept="application/json")
        assert response.status_code == 401, (method, uri)


@pytest.mark.parametrize("uri", ["/api/mcp/executive/register", "/api/extension/enroll", "/dashboard", "/api/v1/chat/completions?x=%2e%2e"])
def test_canonical_paths_are_kept(uri) -> None:
    assert private_gate.canonical_path(uri) == uri.split("?")[0]


# ---- The setup code ---------------------------------------------------------------------------------------------------


def test_setup_code_approves_one_device_once(env) -> None:
    code = private_gate.ensure_setup_code()
    assert code and private_gate.setup_code_file().read_text().strip() == code
    browser = _browser()
    response = browser.post("/private-gate/ui/setup", data={"code": code.lower().replace("-", " ")}, headers=BROWSER)
    assert response.status_code == 303 and response.headers["location"] == "/"
    assert response.cookies.get(private_gate.DEVICE_COOKIE)
    set_cookie = response.headers["set-cookie"].lower()
    assert "httponly" in set_cookie and "secure" in set_cookie and "samesite=lax" in set_cookie and "path=/" in set_cookie
    assert _check(browser).status_code == 200
    assert not private_gate.setup_code_file().exists()
    other = _browser()
    assert other.post("/private-gate/ui/setup", data={"code": code}, headers=BROWSER).status_code == 403
    assert _check(other).status_code == 302
    assert private_gate.ensure_setup_code() is None
    assert "private_gate.device.approved" in _audit_actions(env)


def test_setup_code_expires_after_24_hours(env, monkeypatch) -> None:
    code = private_gate.new_setup_code()
    real = time.time
    monkeypatch.setattr(private_gate, "_now", lambda: real() + private_gate.SETUP_CODE_LIFETIME_SECONDS + 1)
    assert _browser().post("/private-gate/ui/setup", data={"code": code}, headers=BROWSER).status_code == 403
    assert private_gate.current_setup_code() is None


def test_wrong_codes_lock_out_that_address_only_and_never_end_the_code(env, monkeypatch) -> None:
    code = private_gate.new_setup_code()
    for _ in range(private_gate.LOCK_AFTER_FAILURES):
        with pytest.raises(private_gate.GateError) as wrong:
            private_gate.use_setup_code("AAAA-BBBB-CCCC", user_agent="x", ip="203.0.113.7")
        assert wrong.value.status_code == 403
    with pytest.raises(private_gate.GateError) as locked:
        private_gate.use_setup_code(code, user_agent="x", ip="203.0.113.7")
    assert locked.value.status_code == 429
    # Hundreds of wrong codes from many other addresses: nobody else is locked, and the code still works.
    for n in range(200):
        with pytest.raises(private_gate.GateError):
            private_gate.use_setup_code("AAAA-BBBB-CCCC", user_agent="x", ip=f"198.51.100.{n % 250}")
    device_id, _, _ = private_gate.use_setup_code(code, user_agent="x", ip="192.0.2.10")
    assert device_id
    # The lock ends after 15 minutes.
    real = time.time
    monkeypatch.setattr(private_gate, "_now", lambda: real() + private_gate.LOCK_SECONDS + 1)
    code = private_gate.new_setup_code()
    assert private_gate.use_setup_code(code, user_agent="x", ip="203.0.113.7")[0]


def test_an_ipv6_64_counts_as_one_address(env) -> None:
    code = private_gate.new_setup_code()
    for n in range(private_gate.LOCK_AFTER_FAILURES):
        with pytest.raises(private_gate.GateError):
            private_gate.use_setup_code("WRONG", user_agent="x", ip=f"2001:db8:1:2::{n + 1:x}")
    with pytest.raises(private_gate.GateError) as locked:
        private_gate.use_setup_code(code, user_agent="x", ip="2001:db8:1:2:ffff::9")
    assert locked.value.status_code == 429
    assert private_gate.use_setup_code(code, user_agent="x", ip="2001:db8:1:3::1")[0]  # another /64
    assert private_gate.address_key("::ffff:203.0.113.9") == "203.0.113.9"


def test_setup_attempts_are_rate_limited_per_address(env) -> None:
    private_gate.new_setup_code()
    browser = _browser()
    statuses = [browser.post("/private-gate/ui/setup", data={"code": "WRONG"}).status_code for _ in range(12)]
    assert statuses[-1] == 429
    assert "private_gate.setup_code.refused" in _audit_actions(env)


# ---- Approving other devices --------------------------------------------------------------------------------------------


def test_an_administrator_approves_a_new_device_by_its_code(env) -> None:
    newcomer = _browser()
    newcomer.get("/private-gate/ui/", headers=BROWSER)
    view = env["client"].get("/settings/private-access", headers=_h(env)).json()
    assert view["status"] == "not_enforced" and view["enabled"] is False  # no proxy here: said plainly
    assert len(view["pending"]) == 1 and len(view["devices"]) == 1
    request_id = view["pending"][0]["id"]
    assert env["client"].post(f"/settings/private-access/requests/{request_id}/approve", headers=_h(env)).json()["status"] == "approved"
    landed = newcomer.get("/private-gate/ui/", headers=BROWSER)
    assert landed.status_code == 303 and landed.cookies.get(private_gate.DEVICE_COOKIE)
    assert _check(newcomer).status_code == 200
    assert len(env["client"].get("/settings/private-access", headers=_h(env)).json()["devices"]) == 2
    assert env["client"].post(f"/settings/private-access/requests/{request_id}/deny", headers=_h(env)).status_code == 404


def test_settings_answer_only_on_an_approved_device(env) -> None:
    newcomer = _browser()
    newcomer.get("/private-gate/ui/", headers=BROWSER)
    request_id = private_gate.list_pending()[0]["id"]
    bearer_only = TestClient(app, base_url="https://testserver")
    headers = {"Authorization": f"Bearer {env['admin']['token']}", "X-Tenant-ID": env["admin"]["tenant"]}
    assert bearer_only.get("/settings/private-access", headers=headers).status_code == 403
    assert bearer_only.post(f"/settings/private-access/requests/{request_id}/approve", headers=headers).status_code == 403
    assert private_gate.list_pending()[0]["status"] == "pending"


def test_a_denied_device_stays_out(env) -> None:
    newcomer = _browser()
    newcomer.get("/private-gate/ui/", headers=BROWSER)
    request_id = private_gate.list_pending()[0]["id"]
    assert env["client"].post(f"/settings/private-access/requests/{request_id}/deny", headers=_h(env)).json()["status"] == "denied"
    page = newcomer.get("/private-gate/ui/", headers=BROWSER)
    assert page.status_code == 403 and "not approved" in page.text
    assert _check(newcomer).status_code == 302
    assert "private_gate.request.denied" in _audit_actions(env)


def test_one_address_cannot_push_out_anyone_elses_request(env) -> None:
    _, mine = private_gate.open_request(user_agent="x", ip="192.0.2.1")
    for _ in range(10):
        private_gate.open_request(user_agent="x", ip="203.0.113.5")
    codes = {row["code"] for row in private_gate.list_pending()}
    assert mine.code in codes
    assert len(codes) == 1 + private_gate.MAX_PENDING_PER_ADDRESS
    for n in range(private_gate.MAX_PENDING):
        try:
            private_gate.open_request(user_agent="x", ip=f"198.51.100.{n}")
        except private_gate.GateError as full:
            assert full.status_code == 429
            break
    assert mine.code in {row["code"] for row in private_gate.list_pending()}


def test_revoke_rename_and_revoke_all(env) -> None:
    headers = _h(env)
    browser = _browser()
    device_id = _approve(browser)
    renamed = env["client"].patch(f"/settings/private-access/devices/{device_id}", json={"name": "My laptop"}, headers=headers)
    assert renamed.json()["name"] == "My laptop"
    assert env["client"].post(f"/settings/private-access/devices/{device_id}/revoke", headers=headers).json()["status"] == "revoked"
    assert _check(browser).status_code == 302
    third = _browser()
    _approve(third)
    response = env["client"].post("/settings/private-access/devices/revoke-all", json={}, headers=headers)
    assert response.json()["revoked"] == 1
    assert _check(env["client"]).status_code == 200 and _check(third).status_code == 302
    assert {"private_gate.device.revoked", "private_gate.device.revoked_all", "private_gate.device.renamed"} <= set(_audit_actions(env))


def test_settings_are_for_installation_administrators_only(env) -> None:
    other = TestClient(app, base_url="https://testserver")
    body = other.post("/auth/register", json={"email": "member@beta.example", "password": PASSWORD, "full_name": "Beta"}).json()
    _approve(other)
    headers = {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}
    assert other.get("/settings/private-access", headers=headers).status_code == 403
    assert other.post("/settings/private-access/rotate-key", headers=headers).status_code == 403


def test_rotating_the_key_keeps_the_administrators_device(env) -> None:
    headers = _h(env)
    other = _browser()
    _approve(other)
    response = env["client"].post("/settings/private-access/rotate-key", headers=headers)
    assert response.json()["this_device_kept"] is True
    assert _check(env["client"]).status_code == 200
    assert _check(other).status_code == 302


# ---- The cookie -------------------------------------------------------------------------------------------------------


def test_a_tampered_or_expired_cookie_is_refused(env, monkeypatch) -> None:
    browser = _browser()
    _approve(browser)
    value = browser.cookies.get(private_gate.DEVICE_COOKIE)
    body, _, signature = value.partition(".")
    assert private_gate.device_from_cookie(f"{body}.{signature[:-2]}AA") is None
    assert private_gate.device_from_cookie(private_gate.device_cookie_value("someone-else", expires_at=time.time() + 3600, key=b"x" * 32)) is None
    assert private_gate.device_from_cookie(value) is not None
    real = time.time
    monkeypatch.setattr(private_gate, "_now", lambda: real() + private_gate.DEVICE_LIFETIME_SECONDS + 10)
    assert private_gate.device_from_cookie(value) is None


def test_a_cookie_used_from_somewhere_new_is_recorded_and_audited(env) -> None:
    browser = _browser()
    device_id = _approve(browser)
    assert _check(browser, headers={"user-agent": "pytest"}).status_code == 200
    assert _check(browser, headers={"user-agent": "Something else entirely"}).status_code == 200
    assert private_gate.read_state()["devices"][device_id]["user_agent"] == "Something else entirely"
    assert "private_gate.device.seen_elsewhere" in _audit_actions(env)


# ---- Fail closed ------------------------------------------------------------------------------------------------------


def test_an_unreadable_state_lets_nothing_through_and_is_kept(env) -> None:
    browser = _browser()
    _approve(browser)
    path = private_gate.gate_dir() / "state.json"
    path.write_text("{not json", encoding="utf-8")
    private_gate._cache.update(mtime=None, state=None)
    assert _check(browser).status_code == 503
    assert _check(_browser(), "/api/extension/enroll", method="POST", accept="*/*").status_code == 503
    with pytest.raises(private_gate.GateStateError):
        private_gate.open_enrolment(3600)
    with pytest.raises(private_gate.GateStateError):
        private_gate.new_setup_code()
    assert path.read_text(encoding="utf-8") == "{not json"  # never written over


# ---- Machines -----------------------------------------------------------------------------------------------------------


def _ec_proof(key: ec.EllipticCurvePrivateKey, *, token: str, method: str, url: str, iat: int | None = None) -> tuple[str, str]:
    numbers = key.public_key().public_numbers()

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    jwk = {"kty": "EC", "crv": "P-256", "x": b64(numbers.x.to_bytes(32, "big")), "y": b64(numbers.y.to_bytes(32, "big"))}
    thumb = hashlib.sha256(json.dumps({"crv": "P-256", "kty": "EC", "x": jwk["x"], "y": jwk["y"]}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    header = b64(json.dumps({"alg": "ES256", "typ": "dpop+jwt", "jwk": jwk}).encode())
    claims = {"htm": method, "htu": url, "iat": iat or int(time.time()), "jti": secrets.token_hex(8), "ath": b64(hashlib.sha256(token.encode()).digest())} if token else {}
    body = b64(json.dumps(claims).encode())
    r, s = decode_dss_signature(key.sign(f"{header}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{header}.{body}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}", thumb


def test_an_endpoint_agent_passes_only_with_a_bound_proof_on_its_own_routes(env) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    _, thumb = _ec_proof(key, token="", method="POST", url="")
    token = create_endpoint_access_token("id1", tenant_id=env["admin"]["tenant"], endpoint_id="ep1", scopes=["heartbeat"], key_thumbprint=thumb)
    url = "https://hawk.example.com/api/endpoint-agent/heartbeat"
    proof, _ = _ec_proof(key, token=token, method="POST", url=url)
    agent = _browser()
    auth = {"Authorization": f"DPoP {token}"}
    assert _check(agent, "/api/endpoint-agent/heartbeat", method="POST", accept="*/*", headers={**auth, "DPoP": proof}).status_code == 200
    # No proof, a proof for another path or method, a stale proof, another key's proof: refused.
    assert _check(agent, "/api/endpoint-agent/heartbeat", method="POST", accept="*/*", headers=auth).status_code == 401
    assert _check(agent, "/api/endpoint-agent/policy", method="GET", accept="*/*", headers={**auth, "DPoP": proof}).status_code == 401
    assert _check(agent, "/api/endpoint-agent/heartbeat", method="GET", accept="*/*", headers={**auth, "DPoP": proof}).status_code == 401
    stale, _ = _ec_proof(key, token=token, method="POST", url=url, iat=int(time.time()) - 600)
    assert _check(agent, "/api/endpoint-agent/heartbeat", method="POST", accept="*/*", headers={**auth, "DPoP": stale}).status_code == 401
    stranger, _ = _ec_proof(ec.generate_private_key(ec.SECP256R1()), token=token, method="POST", url=url)
    assert _check(agent, "/api/endpoint-agent/heartbeat", method="POST", accept="*/*", headers={**auth, "DPoP": stranger}).status_code == 401
    # The same valid token and proof open nothing outside the agent's own routes.
    for path in ("/api/settings/private-access", "/api/endpoint-agent/msi-enrollment-tokens", "/api/endpoint-agent/enroll"):
        other_proof, _ = _ec_proof(key, token=token, method="POST", url=f"https://hawk.example.com{path}")
        assert _check(agent, path, method="POST", accept="*/*", headers={**auth, "DPoP": other_proof}).status_code == 401, path


def test_a_persons_token_opens_only_the_remote_mcp_routes(env, monkeypatch) -> None:
    machine = _browser()
    token = create_access_token(env["admin"]["user"], env["admin"]["tenant"])
    bearer = {"Authorization": f"Bearer {token}"}
    assert _check(machine, "/api/mcp/executive/rpc", method="POST", accept="application/json", headers=bearer).status_code == 200
    assert _check(machine, "/api/mcp/executive", method="POST", accept="application/json", headers=bearer).status_code == 200
    for path, method in (("/api/auth/me", "GET"), ("/api/settings/private-access", "GET"), ("/api/auth/login", "POST"), ("/api/auth/register", "POST"), ("/api/auth/refresh", "POST"), ("/api/mcp/executive/authorize", "POST"), ("/api/mcp/executive/device", "POST"), ("/dashboard", "GET")):
        assert _check(machine, path, method=method, accept="application/json", headers=bearer).status_code == 401, path
    connector = create_token(subject=env["admin"]["user"], token_type="mcp_connector", expires_delta=timedelta(minutes=5), extra={"scope": "executive_mcp:read", "tenant_id": env["admin"]["tenant"]})
    assert _check(machine, "/api/mcp/executive/rpc", method="POST", accept="application/json", headers={"Authorization": f"Bearer {connector}"}).status_code == 200
    unscoped = create_token(subject=env["admin"]["user"], token_type="mcp_connector", expires_delta=timedelta(minutes=5), extra={"scope": "other"})
    assert _check(machine, "/api/mcp/executive/rpc", method="POST", accept="application/json", headers={"Authorization": f"Bearer {unscoped}"}).status_code == 401
    # Signed out since the token was issued, or a service account: refused.
    with env["db"]() as db:
        db.get(User, env["admin"]["user"]).signed_out_at = datetime.now(UTC) + timedelta(seconds=5)
        db.commit()
    assert _check(machine, "/api/mcp/executive/rpc", method="POST", accept="application/json", headers=bearer).status_code == 401
    with env["db"]() as db:
        user = db.get(User, env["admin"]["user"])
        user.signed_out_at = None
        user.is_service_account = True
        db.commit()
    assert _check(machine, "/api/mcp/executive/rpc", method="POST", accept="application/json", headers=bearer).status_code == 401


def test_unknown_machine_credentials_are_refused_and_then_not_looked_up(env, monkeypatch) -> None:
    machine = _browser()
    assert _check(machine, "/api/extension/policy", accept="application/json", headers={"X-Hawk-Device-Token": "hkd_unknown"}).status_code == 401
    assert _check(machine, "/api/v1/chat/completions", method="POST", accept="application/json", headers={"Authorization": "Bearer hk_app_unknown"}).status_code == 401
    assert _check(machine, "/api/mcp/executive/rpc", method="POST", accept="application/json", headers={"Authorization": "Bearer not.a.token"}).status_code == 401
    monkeypatch.setattr(gate_router.BAD_CREDENTIALS, "limit", 3)
    looked_up: list[str] = []
    monkeypatch.setattr(gate_router, "_machine_credential_valid", lambda request, method, path: looked_up.append(path) or False)
    gate_router.BAD_CREDENTIALS.hits.clear()
    for _ in range(6):
        assert _check(machine, "/api/v1/chat/completions", method="POST", accept="*/*", headers={"Authorization": "Bearer hk_app_guess"}).status_code == 401
    assert len(looked_up) == 3


def test_enrolment_routes_pass_only_while_a_window_is_open_and_only_exactly(env) -> None:
    machine = _browser()
    assert _check(machine, "/api/extension/enroll", method="POST", accept="application/json").status_code == 401
    assert env["client"].post("/settings/private-access/enrolment", json={"minutes": 60}, headers=_h(env)).json()["enrolment_open_until"]
    for path in ("/api/extension/enroll", "/api/endpoint-agent/enroll", "/api/endpoint-agent/auth/challenge", "/api/endpoint-agent/auth/token", "/api/mcp/executive/register", "/api/mcp/executive/token", "/api/mcp/executive/device_authorization"):
        assert _check(machine, path, method="POST", accept="application/json").status_code == 200, path
    # The MCP sign-in forms take a password: never through the window. Nor anything near an enrolment route.
    for path, method in (("/api/mcp/executive/authorize", "POST"), ("/api/mcp/executive/authorize", "GET"), ("/api/mcp/executive/device", "POST"), ("/api/mcp/executive/device", "GET"), ("/api/mcp/executive/token/", "POST"), ("/api/mcp/executive/register", "GET"), ("/api/mcp/executive/registerx", "POST"), ("/api/auth/me", "GET")):
        assert _check(machine, path, method=method, accept="application/json").status_code == 401, (method, path)
    env["client"].post("/settings/private-access/enrolment", json={"minutes": 0}, headers=_h(env))
    assert _check(machine, "/api/extension/enroll", method="POST", accept="application/json").status_code == 401
    assert "private_gate.enrolment_window" in _audit_actions(env)


def test_public_documents_pass_without_anything(env) -> None:
    visitor = _browser()
    for path in sorted(private_gate.PUBLIC_ROUTES):
        assert _check(visitor, path, accept="application/json").status_code == 200, path
        assert _check(visitor, path, method="POST", accept="application/json").status_code == 401, path
    assert _check(visitor, "/.well-known/hawk-evidence-keys.json/../../dashboard").status_code == 302


def test_the_gate_answers_even_without_a_licence(env, monkeypatch) -> None:
    from app.services import activation_service

    monkeypatch.setattr(activation_service, "licence_active", lambda now=None: False)
    assert _check(_browser()).status_code == 302
    assert _browser().get("/private-gate/ui/", headers=BROWSER).status_code == 200


# ---- Email --------------------------------------------------------------------------------------------------------------


def test_the_email_goes_to_installation_administrators_only_and_its_link_is_the_configured_address(env, monkeypatch) -> None:
    from app.services import mailer

    other = TestClient(app, base_url="https://testserver")
    assert other.post("/auth/register", json={"email": "boss@second-tenant.example", "password": PASSWORD, "full_name": "Second Boss"}).status_code == 200
    sent: list[dict] = []
    monkeypatch.setattr(mailer, "smtp_settings", lambda *a, **k: {"host": "smtp.example"})
    monkeypatch.setattr(mailer, "configured", lambda smtp: True)
    monkeypatch.setattr(mailer, "send_mail", lambda to, subject, text, smtp: sent.append({"to": list(to), "text": text}))
    monkeypatch.setattr(settings, "web_origin", "https://hawk.example.com")
    newcomer = _browser()
    newcomer.get("/private-gate/ui/", headers=BROWSER)
    response = newcomer.post("/private-gate/ui/email", headers={"X-Forwarded-Host": "evil.example", **BROWSER})
    assert response.status_code == 200, response.text
    assert sent and sent[0]["to"] == ["owner@acme.example"]  # not the second tenant's owner
    assert "https://hawk.example.com/settings/private-access" in sent[0]["text"] and "evil.example" not in sent[0]["text"]
    # The email approves nothing by itself: there is no approval link to follow.
    assert _browser().post("/private-gate/ui/approve", data={"t": "anything"}).status_code in {404, 405}
    assert private_gate.list_pending()[0]["status"] == "pending"
    # Once per request.
    newcomer.post("/private-gate/ui/email", headers=BROWSER)
    assert len(sent) == 1


# ---- Start-up, backups, CLI and the proxy configuration -------------------------------------------------------------------


def test_start_up_prints_the_setup_code_in_a_banner(env) -> None:
    lines: list[str] = []
    code = private_gate.announce(lines.append, command="python -m app.cli.private_gate new-setup-code")
    assert code and any(code in line for line in lines)
    assert sum(1 for line in lines if line == "=" * 64) == 2
    again: list[str] = []
    assert private_gate.announce(again.append, command="x") == code


def test_the_gate_is_never_in_a_backup_nor_touched_by_a_restore() -> None:
    assert {"private-gate", private_gate.SETUP_CODE_FILE} <= backup_archive.KEEP_OUT


def test_cli_new_setup_code_and_devices(env, capsys) -> None:
    from app.cli import private_gate as cli

    assert cli.main(["new-setup-code"]) == 0
    assert private_gate.current_setup_code() in capsys.readouterr().out
    assert cli.main(["devices"]) == 0
    assert cli.main(["nonsense"]) == 2


def test_the_proxy_puts_every_request_but_the_gate_pages_to_the_check() -> None:
    text = https_proxy.render_caddyfile(mode="http", cert_file=None, key_file=None, private_gate=True)
    assert "forward_auth @hawk_gated api:8000" in text and "uri /private-gate/check" in text
    assert "@hawk_gate_page path /__gate/ /__gate/setup /__gate/email" in text
    assert "@hawk_gated not path /__gate/ /__gate/setup /__gate/email /.well-known/acme-challenge/*" in text
    assert "/__gate/*" not in text
    health = text.split("http://:8081 {", 1)[1]
    assert "forward_auth" not in health
    off = https_proxy.render_caddyfile(mode="http", cert_file=None, key_file=None)
    assert "forward_auth" not in off and "__gate" not in off


def test_with_the_gate_on_the_proxy_answers_only_to_its_own_name() -> None:
    text = https_proxy.render_caddyfile(mode="https", cert_file="/c.pem", key_file="/k.pem", private_gate=True, hosts=["hawk.example.com"])
    assert "https://hawk.example.com:8443 {" in text and "http://hawk.example.com:8080 {" in text
    catch_all = text.split("# Any other name", 1)[1]
    assert "https://:8443 {" in catch_all and "abort" in catch_all and "import acme_challenge" in catch_all
    assert "import hawk" not in catch_all
    # Without the gate, or without a real name, nothing changes.
    assert "# Any other name" not in https_proxy.render_caddyfile(mode="https", cert_file="/c.pem", key_file="/k.pem", hosts=["hawk.example.com"])
    assert https_proxy._site_hosts({"HAWK_HOST": "localhost"}) == []
    assert https_proxy._site_hosts({"HAWK_HOST": "203.0.113.4"}) == []
    assert https_proxy._site_hosts({"HAWK_HOST": "Hawk.Example.com", "PUBLIC_URL": "https://alt.example.com:8443"}) == ["hawk.example.com", "alt.example.com"]
    assert https_proxy._site_hosts({"HAWK_HOST": "bad host;{"}) == []


def test_proxy_config_reads_the_gate_and_the_name_from_the_environment() -> None:
    config = https_proxy.ProxyConfig.from_env({"HAWK_PROXY_DIR": "/x", "HAWK_PRIVATE_GATE": "on", "HAWK_HOST": "hawk.example.com"})
    assert config.private_gate is True and config.hosts == ["hawk.example.com"]
    assert https_proxy.ProxyConfig.from_env({"HAWK_PROXY_DIR": "/x"}).private_gate is False


def test_caddy_accepts_the_gated_configuration(tmp_path) -> None:
    """Caddy itself parses the gated configuration, in every mode (skipped where Caddy is not installed)."""

    import shutil
    import subprocess

    caddy = shutil.which("caddy")
    if not caddy:
        pytest.skip("caddy is not installed here")
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    cert.write_text("x")
    key.write_text("x")
    for mode in ("http", "both", "https"):
        for hosts in ([], ["hawk.example.com"]):
            path = tmp_path / f"Caddyfile-{mode}-{len(hosts)}"
            path.write_text(https_proxy.render_caddyfile(mode=mode, cert_file=str(cert), key_file=str(key), private_gate=True, hosts=hosts))
            result = subprocess.run([caddy, "adapt", "--config", str(path), "--adapter", "caddyfile"], capture_output=True, text=True, timeout=60, check=False)
            assert result.returncode == 0, result.stderr
            assert "/private-gate/check" in json.dumps(json.loads(result.stdout))
