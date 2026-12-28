"""The private access gate behind the real proxy (Caddy), as installed: the Caddyfile Hawk AI writes
(app/services/https_proxy.py) in front of the real API (uvicorn) and a stand-in for the console.

Requests are sent byte for byte (http.client does not clean paths), so what Caddy normalises and what the gate judges
are both exercised: path traversal through the enrolment window, Host header forgery, each machine-credential bypass
and its scope, and failing closed. Skipped where Caddy is not installed (CI installs it for the proxy tests).
"""

from __future__ import annotations

import http.client
import http.server
import shutil
import socket
import subprocess
import threading
import time
from datetime import UTC, datetime

import pytest
from app.api.routers import private_gate as gate_router
from app.core.config import settings
from app.core.security import create_access_token, create_endpoint_access_token
from app.db.models.tenant import Tenant
from app.db.session import Base, get_db
from app.main import app
from app.services import https_proxy, private_gate, user_activity
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from tests.test_private_gate import PASSWORD, TRAVERSALS, _ec_proof

CADDY = shutil.which("caddy")
pytestmark = pytest.mark.skipif(not CADDY, reason="caddy is not installed here")
NAME = "testserver"  # the installation's name (HAWK_HOST); also a host the API trusts in tests


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_for(port: int, seconds: float = 20.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"nothing answers on {port}")


class _Console(http.server.BaseHTTPRequestHandler):
    def _answer(self) -> None:
        body = f"console:{self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _answer

    def log_message(self, *args) -> None:
        pass


@pytest.fixture(scope="module")
def stack(tmp_path_factory):
    import uvicorn

    root = tmp_path_factory.mktemp("gate-caddy")
    patch = pytest.MonkeyPatch()
    engine = create_engine(f"sqlite+pysqlite:///{root / 'gate.sqlite3'}", connect_args={"check_same_thread": False})
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    patch.setattr(user_activity, "session_factory", factory)
    patch.setattr(gate_router, "session_factory", factory)
    patch.setattr(settings, "hawk_data_dir", str(root / "data"))
    patch.setenv("HAWK_PRIVATE_GATE", "on")
    private_gate._cache.update(mtime=None, state=None)
    private_gate._key_cache.clear()

    api_port, web_port, p_https, p_http, p_health = (_free_port() for _ in range(5))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="warning", lifespan="off"))
    threading.Thread(target=server.run, daemon=True).start()
    console = http.server.ThreadingHTTPServer(("127.0.0.1", web_port), _Console)
    threading.Thread(target=console.serve_forever, daemon=True).start()
    _wait_for(api_port)

    text = https_proxy.render_caddyfile(
        mode="http", cert_file=None, key_file=None, api_upstream=f"127.0.0.1:{api_port}", web_upstream=f"127.0.0.1:{web_port}", private_gate=True, hosts=[NAME]
    )
    text = text.replace(":8443", f":{p_https}").replace(":8080", f":{p_http}").replace(":8081", f":{p_health}")
    caddyfile = root / "Caddyfile"
    caddyfile.write_text(text)
    log = open(root / "caddy.log", "w")
    proxy = subprocess.Popen([CADDY, "run", "--config", str(caddyfile), "--adapter", "caddyfile"], stdout=log, stderr=subprocess.STDOUT, env={"HOME": str(root), "XDG_DATA_HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": "/usr/bin:/bin"})
    try:
        _wait_for(p_https)
        _wait_for(p_health)
        yield {"port": p_https, "http_port": p_http, "health": p_health, "db": factory, "root": root}
    finally:
        proxy.terminate()
        proxy.wait(timeout=10)
        log.close()
        server.should_exit = True
        console.shutdown()
        app.dependency_overrides.clear()
        patch.undo()
        engine.dispose()


@pytest.fixture()
def admin(stack):
    """An owner of the installation (registered once)."""

    from fastapi.testclient import TestClient

    if "admin" not in stack:
        client = TestClient(app, base_url="https://testserver")
        body = client.post("/auth/register", json={"email": "owner@gate.example", "password": PASSWORD, "full_name": "Owner"}).json()
        stack["admin"] = {"user": body["user"]["id"], "tenant": body["tenants"][0]["id"]}
        with stack["db"]() as db:
            db.get(Tenant, stack["admin"]["tenant"]).created_at = datetime(2020, 1, 1, tzinfo=UTC)
            db.commit()
    gate_router.BAD_CREDENTIALS.hits.clear()
    return stack["admin"]


def _send(stack, method: str, raw_path: str, *, host: str = NAME, headers: dict[str, str] | None = None, port: int | None = None) -> tuple[int, str]:
    """One request, the path sent exactly as given. (0, '') when the proxy closes the connection without answering."""

    conn = http.client.HTTPConnection("127.0.0.1", port or stack["port"], timeout=10)
    try:
        conn.putrequest(method, raw_path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host)
        for key, value in (headers or {}).items():
            conn.putheader(key, value)
        conn.putheader("Content-Length", "0")
        conn.endheaders()
        response = conn.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    except (http.client.RemoteDisconnected, ConnectionResetError, http.client.BadStatusLine):
        return 0, ""
    finally:
        conn.close()


def _cookie(device_id: str) -> dict[str, str]:
    device = private_gate.read_state()["devices"][device_id]
    return {"Cookie": f"{private_gate.DEVICE_COOKIE}={private_gate.device_cookie_value(device_id, expires_at=device['expires_at'])}"}


def _device() -> str:
    with private_gate.changing() as state:
        device_id, _ = private_gate._new_device(state, name="laptop", user_agent="pytest", ip="127.0.0.1", approved_by="test")
    return device_id


def _gate_refused(status: int, body: str) -> bool:
    """The gate's own refusal (not an answer from Hawk AI behind it)."""

    return (status == 401 and body == "Unauthorized") or status == 302


def test_without_approval_nothing_but_the_gate_page(stack, admin) -> None:
    assert _gate_refused(*_send(stack, "GET", "/", headers={"Accept": "text/html"}))
    status, body = _send(stack, "GET", "/__gate/", headers={"Accept": "text/html", "User-Agent": "pytest"})
    assert status == 200 and "Private access" in body
    assert _gate_refused(*_send(stack, "GET", "/api/auth/me"))
    assert _gate_refused(*_send(stack, "GET", "/__gate/anything-else"))


def test_an_approved_device_reaches_the_console_and_the_api(stack, admin) -> None:
    cookie = _cookie(_device())
    status, body = _send(stack, "GET", "/dashboard", headers=cookie)
    assert status == 200 and body == "console:/dashboard"
    status, body = _send(stack, "GET", "/api/private-gate/check", headers=cookie)
    assert status == 200


@pytest.mark.parametrize("raw_path", TRAVERSALS + ["/api/mcp/executive/../../../", "/api/mcp/executive/%2e%2e/%2e%2e/%2e%2e/"])
def test_no_crafted_path_rides_the_enrolment_window(stack, admin, raw_path) -> None:
    private_gate.open_enrolment(3600)
    try:
        for method in ("GET", "POST"):
            status, body = _send(stack, method, raw_path, headers={"Accept": "application/json"})
            assert status in {0, 400, 401}, (method, raw_path, status, body[:200])
            assert "console:" not in body and "devices" not in body, (method, raw_path)
    finally:
        private_gate.open_enrolment(0)


def test_the_window_opens_exact_enrolment_routes_only(stack, admin) -> None:
    private_gate.open_enrolment(3600)
    try:
        status, body = _send(stack, "POST", "/api/mcp/executive/register", headers={"Content-Type": "application/json"})
        assert not _gate_refused(status, body), (status, body)  # the API's own answer (no body: 422)
        for path in ("/api/mcp/executive/authorize", "/api/mcp/executive/device", "/api/mcp/executive/token/", "/API/mcp/executive/register"):
            assert _gate_refused(*_send(stack, "POST", path)), path
    finally:
        private_gate.open_enrolment(0)
    assert _gate_refused(*_send(stack, "POST", "/api/mcp/executive/register"))


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1", "testserver.evil.example", ""])
def test_a_forged_host_header_gets_nothing(stack, admin, host) -> None:
    cookie = _cookie(_device())
    status, body = _send(stack, "GET", "/dashboard", host=host, headers=cookie)
    assert status in {0, 400} and "console:" not in body, (host, status)
    status, body = _send(stack, "POST", "/__gate/email", host=host, headers={"User-Agent": "pytest"})
    assert status in {0, 400}, (host, status)
    status, body = _send(stack, "GET", "/dashboard", host=host, headers=cookie, port=stack["http_port"])
    assert status in {0, 400} and "console:" not in body


def test_lets_encrypt_and_the_health_check_still_answer_any_host(stack, admin) -> None:
    status, _ = _send(stack, "GET", "/.well-known/acme-challenge/abc", host="evil.example")
    assert status not in {0, 401, 302}  # reaches the API (which knows no such challenge)
    status, body = _send(stack, "GET", "/", host="anything", port=stack["health"])
    assert status == 200 and body == "ok"


def test_public_documents_pass_and_only_by_get(stack, admin) -> None:
    status, body = _send(stack, "GET", "/api/mcp/executive/.well-known/oauth-protected-resource")
    assert status == 200 and "resource" in body
    status, body = _send(stack, "GET", "/.well-known/hawk-evidence-keys.json")
    assert not _gate_refused(status, body)
    assert _gate_refused(*_send(stack, "POST", "/api/mcp/executive/.well-known/oauth-protected-resource"))


def test_a_persons_token_opens_the_remote_mcp_routes_only(stack, admin) -> None:
    bearer = {"Authorization": f"Bearer {create_access_token(admin['user'], admin['tenant'])}", "Content-Type": "application/json"}
    status, body = _send(stack, "POST", "/api/mcp/executive/rpc", headers=bearer)
    assert not _gate_refused(status, body), (status, body)
    for method, path in (("GET", "/api/auth/me"), ("GET", "/api/settings/private-access"), ("POST", "/api/auth/login"), ("POST", "/api/mcp/executive/authorize"), ("GET", "/dashboard")):
        assert _gate_refused(*_send(stack, method, path, headers=bearer)), path


def test_an_endpoint_agents_token_needs_its_proof_and_its_own_routes(stack, admin) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    _, thumb = _ec_proof(key, token="", method="POST", url="")
    token = create_endpoint_access_token("id1", tenant_id=admin["tenant"], endpoint_id="ep1", scopes=["heartbeat"], key_thumbprint=thumb)
    proof, _ = _ec_proof(key, token=token, method="POST", url=f"https://{NAME}/api/endpoint-agent/heartbeat")
    auth = {"Authorization": f"DPoP {token}"}
    status, body = _send(stack, "POST", "/api/endpoint-agent/heartbeat", headers={**auth, "DPoP": proof})
    assert not _gate_refused(status, body)  # past the gate; the API then checks the identity itself
    assert _gate_refused(*_send(stack, "POST", "/api/endpoint-agent/heartbeat", headers=auth))
    other, _ = _ec_proof(key, token=token, method="POST", url=f"https://{NAME}/api/settings/private-access")
    assert _gate_refused(*_send(stack, "POST", "/api/settings/private-access", headers={**auth, "DPoP": other}))


def test_unknown_machine_credentials_are_refused(stack, admin) -> None:
    assert _gate_refused(*_send(stack, "GET", "/api/extension/policy", headers={"X-Hawk-Device-Token": "hkd_unknown"}))
    assert _gate_refused(*_send(stack, "POST", "/api/v1/chat/completions", headers={"Authorization": "Bearer hk_app_unknown"}))


def test_an_unreadable_state_fails_closed_behind_the_proxy(stack, admin) -> None:
    cookie = _cookie(_device())
    path = private_gate.gate_dir() / "state.json"
    kept = path.read_bytes()
    try:
        path.write_text("{damaged", encoding="utf-8")
        private_gate._cache.update(mtime=None, state=None)
        status, body = _send(stack, "GET", "/dashboard", headers=cookie)
        assert status == 503 and "console:" not in body
    finally:
        path.write_bytes(kept)
        private_gate._cache.update(mtime=None, state=None)
    assert _send(stack, "GET", "/dashboard", headers=cookie)[0] == 200
