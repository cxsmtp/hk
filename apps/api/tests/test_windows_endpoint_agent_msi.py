"""The Windows endpoint agent (user mode): the MSI download centre (app/services/endpoint_agent_downloads.py,
GET /downloads/windows-endpoint-agent and /downloads/HawkAIEndpointAgent-x64.msi) and the administrator's one-time
ENROLLMENT_TOKEN (POST /endpoint-agent/msi-enrollment-tokens), down to the device enrolling with it once."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.api.routers import downloads as downloads_router
from app.db.models.ai_system import AISystem
from app.db.models.audit import AuditLog
from app.db.session import Base, get_db
from app.main import app
from app.services import endpoint_agent_downloads as windows_agent
from app.services import extension_downloads as ext
from app.services.endpoint_identity_service import build_enrollment_statement, public_key_thumbprint

PASSWORD = "Password123!"
PROXY = {"X-Forwarded-Prefix": "/api"}
MSI_BYTES = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"fake msi body for the download test" * 10
PRODUCT_CODE = "{0A1B2C3D-4E5F-4061-8293-A4B5C6D7E8F9}"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@pytest.fixture()
def release_env(tmp_path, monkeypatch):
    root = tmp_path / "endpoint-agent-release"
    root.mkdir()
    monkeypatch.setenv("HAWK_ENDPOINT_AGENT_RELEASE_DIR", str(root))
    monkeypatch.setenv("HTTP_REDIRECT_PORT", "3080")
    for name in ("HAWK_ENDPOINT_AGENT_MSI_URL", "HAWK_ENDPOINT_AGENT_MSI_SHA256", "HAWK_ENDPOINT_AGENT_MSI_SIGNED"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(ext, "https_state", lambda: ("http", False))
    downloads_router.limiter.reset()
    windows_agent._load_dir.cache_clear()
    yield root
    downloads_router.limiter.reset()
    windows_agent._load_dir.cache_clear()


def _write_release(root, *, signed: bool = False, body: bytes = MSI_BYTES, sha: str | None = None):
    (root / windows_agent.MSI_NAME).write_bytes(body)
    (root / "release.json").write_text("\ufeff" + json.dumps({
        "schema": "hawk.endpoint-agent-release",
        "version": "0.3.77",
        "platform": "x64",
        "file": windows_agent.MSI_NAME,
        "size": len(body),
        "sha256": sha or hashlib.sha256(body).hexdigest(),
        "signed": signed,
        "signing": "pfx" if signed else "none",
        "signer": "CN=Cyquake" if signed else "",
        "product_code": PRODUCT_CODE,
        "kernel_floor": False,
    }), encoding="utf-8")


def _public(base_url: str = "http://localhost:3080") -> TestClient:
    return TestClient(app, base_url=base_url, raise_server_exceptions=False)


def _item(client: TestClient) -> dict:
    listing = client.get("/downloads", headers=PROXY)
    assert listing.status_code == 200, listing.text
    return next(entry for entry in listing.json()["downloads"] if entry["id"] == "windows-endpoint-agent")


# ---- Download centre ----------------------------------------------------------------------------------------------


def test_without_a_package_the_card_says_where_to_put_one(release_env):
    client = _public()
    item = _item(client)
    assert item["available"] is False and item["files"] == [] and item["message"] == windows_agent.MISSING_MESSAGE
    assert item["signed"] is False
    assert client.get("/downloads/HawkAIEndpointAgent-x64.msi", headers=PROXY).status_code == 404
    info = client.get("/downloads/windows-endpoint-agent", headers=PROXY).json()
    assert info["commands"]["install"].startswith("msiexec /i HawkAIEndpointAgent-x64.msi /qn")
    assert windows_agent.TOKEN_PLACEHOLDER in info["commands"]["install"]


def test_an_unsigned_package_is_served_with_its_digest_and_says_it_is_unsigned(release_env):
    _write_release(release_env)
    client = _public()
    item = _item(client)
    assert item["available"] is True and item["signed"] is False and item["version"] == "0.3.77"
    msi = item["files"][0]
    assert msi["sha256"] == hashlib.sha256(MSI_BYTES).hexdigest() and msi["size"] == len(MSI_BYTES)
    assert msi["url"] == "http://localhost:3080/api/downloads/HawkAIEndpointAgent-x64.msi"
    assert windows_agent.UNSIGNED_NOTE in item["notes"] and windows_agent.KERNEL_FLOOR_NOTE in item["notes"]
    assert "SECURITY_PROFILE=development" in item["commands"]["install"]
    assert 'SERVER_URL="http://localhost:3080/api"' in item["commands"]["install"]
    assert item["commands"]["uninstall"] == f"msiexec /x {PRODUCT_CODE} /qn /norestart"
    assert item["commands"]["intune"]["steps"] and item["commands"]["configMgr"]["install"] and item["commands"]["gpo"]["install"]
    response = client.get("/downloads/HawkAIEndpointAgent-x64.msi", headers=PROXY)
    assert response.status_code == 200 and response.content == MSI_BYTES
    assert response.headers["x-content-sha256"] == hashlib.sha256(MSI_BYTES).hexdigest()
    assert "set-cookie" not in response.headers


def test_a_signed_package_drops_the_development_profile(release_env):
    _write_release(release_env, signed=True)
    item = _item(_public())
    assert item["signed"] is True and item["signer"] == "CN=Cyquake"
    assert "SECURITY_PROFILE" not in item["commands"]["install"]
    assert windows_agent.UNSIGNED_NOTE not in item["notes"]


def test_a_package_that_does_not_match_its_digest_is_not_offered(release_env):
    _write_release(release_env, sha="0" * 64)
    client = _public()
    assert _item(client)["available"] is False
    assert client.get("/downloads/HawkAIEndpointAgent-x64.msi", headers=PROXY).status_code == 404


def test_an_external_address_is_linked_not_served(release_env, monkeypatch):
    monkeypatch.setenv("HAWK_ENDPOINT_AGENT_MSI_URL", "https://downloads.example.com/hawk/HawkAIEndpointAgent-x64.msi")
    monkeypatch.setenv("HAWK_ENDPOINT_AGENT_MSI_SHA256", "ab" * 32)
    monkeypatch.setenv("HAWK_ENDPOINT_AGENT_MSI_SIGNED", "true")
    client = _public()
    item = _item(client)
    assert item["available"] is True and item["signed"] is True
    assert item["files"][0]["url"] == "https://downloads.example.com/hawk/HawkAIEndpointAgent-x64.msi"
    assert item["files"][0]["path"] is None
    assert client.get("/downloads/HawkAIEndpointAgent-x64.msi", headers=PROXY).status_code == 404
    monkeypatch.setenv("HAWK_ENDPOINT_AGENT_MSI_URL", "http://downloads.example.com/plain.msi")
    assert _item(client)["available"] is False


def test_the_download_centre_stays_open_while_deactivated(release_env, monkeypatch):
    from app.services import activation_service

    _write_release(release_env)
    monkeypatch.setattr(activation_service, "licence_active", lambda now=None: False)
    client = _public()
    for path in ("/downloads/windows-endpoint-agent", "/downloads/HawkAIEndpointAgent-x64.msi"):
        assert client.get(path, headers=PROXY).status_code == 200, path


# ---- Enrolment token ----------------------------------------------------------------------------------------------


@pytest.fixture()
def client(tmp_path, release_env):
    engine = create_engine(
        f"sqlite+pysqlite:///{tmp_path / 'msi-token.sqlite3'}", connect_args={"check_same_thread": False}
    )
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    test_client = TestClient(app, base_url="http://localhost:3080")
    test_client.session_local = session_local  # type: ignore[attr-defined]
    try:
        yield test_client
    finally:
        test_client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(engine)
        engine.dispose()


def _register(client: TestClient, email: str) -> dict:
    response = client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Windows Admin"})
    assert response.status_code == 200, response.text
    body = response.json()
    tenant_id = body["tenants"][0]["id"]
    with client.session_local() as db:  # type: ignore[attr-defined]
        system = AISystem(tenant_id=tenant_id, name="Endpoint fleet", status="active", risk_tier="limited")
        db.add(system)
        db.commit()
        system_id = system.id
    return {
        "headers": {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": tenant_id, **PROXY},
        "tenant_id": tenant_id,
        "user_id": body["user"]["id"],
        "ai_system_id": system_id,
    }


def _decode(token: str) -> dict:
    assert token.startswith("hawkenr1.")
    body = token[len("hawkenr1."):]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _enroll(client: TestClient, decoded: dict, endpoint_id: str):
    key = ec.generate_private_key(ec.SECP256R1())
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    timestamp = int(datetime.now(timezone.utc).timestamp())
    statement = build_enrollment_statement(
        authorization_id=decoded["a"],
        tenant_id=decoded["t"],
        endpoint_id=endpoint_id,
        key_provider="windows_tpm_cng",
        public_key_thumbprint=public_key_thumbprint(public_pem),
        nonce=decoded["n"],
        timestamp=timestamp,
    )
    return client.post("/endpoint-agent/enroll", json={
        "authorization_id": decoded["a"],
        "enrollment_code": decoded["c"],
        "enrollment_nonce": decoded["n"],
        "tenant_id": decoded["t"],
        "endpoint_id": endpoint_id,
        "key_provider": "windows_tpm_cng",
        "public_key_pem": public_pem,
        "timestamp": timestamp,
        "signature": _b64url(key.sign(statement, ec.ECDSA(hashes.SHA256()))),
    })


def test_admin_makes_a_single_use_token_that_enrolls_one_windows_device(client):
    _write_release(windows_agent.release_dir())
    owner = _register(client, "windows-admin@example.com")
    response = client.post("/endpoint-agent/msi-enrollment-tokens", headers=owner["headers"], json={
        "ai_system_id": owner["ai_system_id"], "endpoint_id": "finance-laptop-12", "expires_in_minutes": 240,
    })
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    decoded = _decode(body["token"])
    assert decoded["t"] == owner["tenant_id"] and decoded["s"] == owner["ai_system_id"] and decoded["e"] == "finance-laptop-12"
    expires = datetime.fromisoformat(body["expires_at"].replace("Z", "+00:00"))
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    assert decoded["x"] == int(expires.timestamp())
    assert 235 * 60 < decoded["x"] - datetime.now(timezone.utc).timestamp() <= 240 * 60
    assert body["server_url"] == "http://localhost:3080/api"
    assert f'ENROLLMENT_TOKEN="{body["token"]}"' in body["commands"]["install"]
    assert body["signed"] is False and "SECURITY_PROFILE=development" in body["commands"]["install"]

    with client.session_local() as db:  # type: ignore[attr-defined]
        audit = db.scalars(select(AuditLog).where(AuditLog.action == "endpoint.identity.msi_enrollment_token_issued")).all()
    assert len(audit) == 1
    recorded = json.dumps(audit[0].payload if hasattr(audit[0], "payload") else {}, default=str)
    assert decoded["c"] not in recorded and decoded["n"] not in recorded and body["token"] not in recorded

    # The device chooses neither the tenant nor the endpoint: a different endpoint id is refused.
    assert _enroll(client, decoded, "someone-else").status_code in (401, 403, 409, 422)
    enrolled = _enroll(client, decoded, "finance-laptop-12")
    assert enrolled.status_code == 200, enrolled.text
    assert enrolled.json()["tenant_id"] == owner["tenant_id"]
    # Single use.
    assert _enroll(client, decoded, "finance-laptop-12").status_code in (401, 403, 409, 422)


def test_token_request_is_checked(client):
    owner = _register(client, "windows-admin2@example.com")
    other = _register(client, "other-tenant@example.com")
    url = "/endpoint-agent/msi-enrollment-tokens"
    assert client.post(url, json={"ai_system_id": owner["ai_system_id"]}, headers=PROXY).status_code == 401
    refused = client.post(url, headers=owner["headers"], json={"ai_system_id": other["ai_system_id"]})
    assert refused.status_code == 422 and "AI system" in refused.text
    assert client.post(url, headers=owner["headers"], json={"ai_system_id": owner["ai_system_id"], "expires_in_minutes": 10080}).status_code == 422
    assert client.post(url, headers=owner["headers"], json={"ai_system_id": owner["ai_system_id"], "endpoint_id": "../../x"}).status_code == 422
    assert client.post(url, headers=owner["headers"], json={"ai_system_id": owner["ai_system_id"], "assigned_user_id": other["user_id"]}).status_code == 422
    assert client.post(url, headers=owner["headers"], json={"ai_system_id": owner["ai_system_id"], "tenant_id": other["tenant_id"]}).status_code == 422
    fine = client.post(url, headers=owner["headers"], json={"ai_system_id": owner["ai_system_id"]})
    assert fine.status_code == 200 and _decode(fine.json()["token"])["e"] == ""


# ---- Security review fixes (HK-00.03.77) ---------------------------------------------------------------------------


def test_the_enrolled_endpoint_keeps_the_ai_system_the_console_chose(client):
    from app.db.models.endpoint_identity import EndpointDeviceIdentity, EndpointEnrollmentAuthorization

    owner = _register(client, "windows-bind@example.com")
    body = client.post("/endpoint-agent/msi-enrollment-tokens", headers=owner["headers"], json={
        "ai_system_id": owner["ai_system_id"], "endpoint_id": "bound-laptop",
    }).json()
    decoded = _decode(body["token"])
    with client.session_local() as db:  # type: ignore[attr-defined]
        record = db.get(EndpointEnrollmentAuthorization, decoded["a"])
        assert record.ai_system_id == owner["ai_system_id"] and record.endpoint_id == "bound-laptop"
        expires = record.expires_at if record.expires_at.tzinfo else record.expires_at.replace(tzinfo=timezone.utc)
    # The default lifetime is one hour.
    assert 55 * 60 < (expires - datetime.now(timezone.utc)).total_seconds() <= 60 * 60
    # Editing the AI system inside the token changes nothing: the server uses its own record.
    tampered = dict(decoded, s="some-other-system")
    assert _enroll(client, tampered, "bound-laptop").status_code == 200
    with client.session_local() as db:  # type: ignore[attr-defined]
        identity = db.scalar(select(EndpointDeviceIdentity).where(EndpointDeviceIdentity.endpoint_id == "bound-laptop"))
        assert identity.ai_system_id == owner["ai_system_id"]


def test_a_bound_endpoint_may_not_decide_for_another_ai_system():
    from types import SimpleNamespace

    from fastapi import HTTPException

    from app.api.routers.endpoint_agent import _require_bound_ai_system
    from app.api.routers.gateway import LLMInterceptRequest

    def principal(bound):
        return SimpleNamespace(identity=SimpleNamespace(ai_system_id=bound))

    class Extra(LLMInterceptRequest.__base__):  # a pydantic model that allows extra fields
        model_config = {"extra": "allow"}

    ours = SimpleNamespace(ai_system_id="sys-a")
    theirs = SimpleNamespace(ai_system_id="sys-b")
    _require_bound_ai_system(principal("sys-a"), ours)
    _require_bound_ai_system(principal(None), theirs)  # older enrolments carry no binding
    _require_bound_ai_system(principal("sys-a"), SimpleNamespace())  # payloads without the field
    with pytest.raises(HTTPException) as refused:
        _require_bound_ai_system(principal("sys-a"), theirs)
    assert refused.value.status_code == 403
    with pytest.raises(HTTPException):
        _require_bound_ai_system(principal("sys-a"), Extra(ai_system_id="sys-b"))


def test_a_general_token_cannot_revive_a_revoked_endpoint(client):
    owner = _register(client, "windows-revoke@example.com")
    url = "/endpoint-agent/msi-enrollment-tokens"
    first = _decode(client.post(url, headers=owner["headers"], json={"ai_system_id": owner["ai_system_id"]}).json()["token"])
    assert _enroll(client, first, "victim-laptop").status_code == 200
    revoked = client.post(
        "/endpoint-agent/identities/victim-laptop/revoke", headers=owner["headers"], json={"reason": "lost laptop"}
    )
    assert revoked.status_code == 200, revoked.text
    second = _decode(client.post(url, headers=owner["headers"], json={"ai_system_id": owner["ai_system_id"]}).json()["token"])
    assert _enroll(client, second, "victim-laptop").status_code == 409
    # A token issued for that endpoint (as the console's re-enrolment does) may bring it back.
    named = _decode(client.post(url, headers=owner["headers"], json={
        "ai_system_id": owner["ai_system_id"], "endpoint_id": "victim-laptop",
    }).json()["token"])
    assert _enroll(client, named, "victim-laptop").status_code == 200


def test_the_served_msi_is_hashed_from_the_handle_it_streams(release_env):
    _write_release(release_env)
    client = _public()
    assert client.get("/downloads/HawkAIEndpointAgent-x64.msi", headers=PROXY).status_code == 200
    # Swap the file for one of the same size and the same modification time: the cached listing would not notice.
    path = release_env / windows_agent.MSI_NAME
    stat = path.stat()
    path.write_bytes(bytes(len(MSI_BYTES)))
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
    assert client.get("/downloads/HawkAIEndpointAgent-x64.msi", headers=PROXY).status_code == 404


def test_unsigned_over_plain_http_is_evaluation_only(release_env):
    _write_release(release_env)
    item = _item(_public())
    assert item["evaluationOnly"] is True and windows_agent.EVALUATION_NOTE in item["notes"]
    _write_release(release_env, signed=True)
    windows_agent._load_dir.cache_clear()
    signed = _item(_public())
    assert signed["evaluationOnly"] is False and windows_agent.EVALUATION_NOTE not in signed["notes"]
