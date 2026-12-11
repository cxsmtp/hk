"""Silent rollout of the browser extension (app/services/extension_device_service.py, extension_rollout_scripts.py,
app/api/routers/extension_devices.py): enrolment tokens, device credentials and their fence, heartbeats, the Devices
list and its CSV, and the per-OS scripts."""

from __future__ import annotations

import csv
import io
import logging
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.models.account_identity import AIAccountObservation
from app.db.models.activity_audit import DeploymentEndpoint
from app.db.models.audit import AuditLog
from app.db.models.extension_device import ExtensionDeviceCredential, ExtensionEnrollmentToken
from app.db.session import Base, get_db
from app.main import app
from app.services import extension_device_service as devices
from app.services import extension_rollout_scripts as rollout

PASSWORD = "Password123!"


@pytest.fixture()
def test_env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'rollout.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    devices.enroll_rate_limiter._events.clear()
    client = TestClient(app)
    try:
        yield {"client": client, "SessionLocal": session_local}
    finally:
        client.close()
        app.dependency_overrides.clear()
        devices.enroll_rate_limiter._events.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _owner(client: TestClient, email: str) -> dict[str, str]:
    response = client.post("/auth/register", json={"email": email, "password": PASSWORD, "full_name": "Rollout Owner"})
    assert response.status_code == 200, response.text
    body = response.json()
    return {"token": body["access_token"], "tenant_id": body["tenants"][0]["id"], "user_id": body["user"]["id"], "email": email}


def _admin(owner: dict[str, str]) -> dict[str, str]:
    return {"Authorization": f"Bearer {owner['token']}", "X-Tenant-ID": owner["tenant_id"]}


def _device(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


FACTS = {
    "endpoint_id": "ep_localrandom0001",
    "hostname": "FIN-LAPTOP-042",
    "serial_number": "5CD1234XYZ",
    "asset_tag": "ACME-0042",
    "os_type": "windows",
    "os_version": "Windows 11 Pro 10.0.22631",
    "os_user": "ACME\\jane",
    "browser_type": "chrome",
    "browser_version": "131.0.6778.86",
    "browser_profile": "Default",
    "extension_version": "0.1.9",
    "identity_source": "browser_profile",
    "hardware_source": "managed_policy",
}


def _make_token(client, owner, **body) -> dict:
    response = client.post("/extension/enrollment-tokens", headers=_admin(owner), json={"label": "Wave 1", **body})
    assert response.status_code == 200, response.text
    return response.json()


def _enroll(client, raw_token, **extra):
    return client.post("/extension/enroll", json={"enrollment_token": raw_token, **FACTS, **extra})


def test_enrolment_gives_a_device_credential_that_works_without_sign_in(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-owner@example.com")
    made = _make_token(client, owner)
    raw = made["token"]
    assert raw.startswith("hket_") and made["enrollmentToken"]["prefix"] in raw
    assert made["enrollmentToken"]["state"] == "active"

    enrolled = _enroll(client, raw, tenant_id=owner["tenant_id"], profile_email=owner["email"])
    assert enrolled.status_code == 200, enrolled.text
    body = enrolled.json()
    assert body["device_token"].startswith("hkd_")
    assert body["device_id"] == FACTS["endpoint_id"]
    assert body["tenant_id"] == owner["tenant_id"]
    assert body["person"] == {"email": owner["email"], "os_user": "ACME\\jane", "source": "browser_profile", "user_id": owner["user_id"]}

    device = _device(body["device_token"])
    sync = client.get("/extension/policy-sync", headers=device)
    assert sync.status_code == 200, sync.text
    assert sync.json()["tenant_id"] == owner["tenant_id"]
    status_report = client.post("/extension/status", headers=device, json={"status": "healthy", "reason": "startup"})
    assert status_report.status_code in (200, 422), status_report.text

    with test_env["SessionLocal"]() as db:
        endpoint = db.get(DeploymentEndpoint, FACTS["endpoint_id"])
        assert endpoint.serial_number == "5CD1234XYZ" and endpoint.hostname == "FIN-LAPTOP-042"
        assert endpoint.user_id == owner["user_id"] and endpoint.enrolled_at is not None
        credential = db.scalar(select(ExtensionDeviceCredential))
        assert credential.credential_hash != body["device_token"] and len(credential.credential_hash) == 64
        token_row = db.scalar(select(ExtensionEnrollmentToken))
        assert token_row.token_hash != raw and token_row.use_count == 1
        actions = [row.action for row in db.scalars(select(AuditLog)).all()]
        assert "extension.enrollment_token.created" in actions and "extension.device.enrolled" in actions


def test_the_same_machine_enrolling_again_is_one_device(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-reinstall@example.com")
    raw = _make_token(client, owner)["token"]
    first = _enroll(client, raw).json()
    # Reinstalled: a new random local id, same serial, browser and profile.
    second = _enroll(client, raw, endpoint_id="ep_localrandom0002").json()
    assert second["device_id"] == first["device_id"]
    assert client.get("/extension/policy-sync", headers=_device(first["device_token"])).status_code == 401
    assert client.get("/extension/policy-sync", headers=_device(second["device_token"])).status_code == 200


def test_invalid_revoked_and_expired_tokens_are_refused(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-refused@example.com")
    assert _enroll(client, "hket_000000000000_nope").status_code == 401
    assert _enroll(client, "not-a-token").status_code == 401

    made = _make_token(client, owner)
    revoked = client.post(f"/extension/enrollment-tokens/{made['enrollmentToken']['id']}/revoke", headers=_admin(owner))
    assert revoked.status_code == 200 and revoked.json()["state"] == "revoked"
    refused = _enroll(client, made["token"])
    assert refused.status_code == 401 and refused.json()["detail"]["code"] == "enrollment_token_revoked"

    expiring = _make_token(client, owner, expires_in_days=1)
    with test_env["SessionLocal"]() as db:
        row = db.get(ExtensionEnrollmentToken, expiring["enrollmentToken"]["id"])
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()
    expired = _enroll(client, expiring["token"])
    assert expired.status_code == 401 and expired.json()["detail"]["code"] == "enrollment_token_expired"

    other = _make_token(client, owner)
    mismatch = _enroll(client, other["token"], tenant_id="some-other-tenant")
    assert mismatch.status_code == 403


def test_rotation_revokes_the_old_token(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-rotate@example.com")
    old = _make_token(client, owner)
    new = _make_token(client, owner, rotate=True)
    assert new["revokedPrefixes"] == [old["enrollmentToken"]["prefix"]]
    assert _enroll(client, old["token"]).status_code == 401
    assert _enroll(client, new["token"]).status_code == 200
    listing = client.get("/extension/enrollment-tokens", headers=_admin(owner)).json()["tokens"]
    assert [t["state"] for t in listing] == ["active", "revoked"]
    assert all("token" not in t and "token_hash" not in t for t in listing)


def test_enrolment_is_rate_limited(test_env, monkeypatch) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-limit@example.com")
    raw = _make_token(client, owner)["token"]
    monkeypatch.setattr(devices, "ENROLL_LIMIT_PER_ADDRESS", 2)
    codes = [_enroll(client, raw).status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    limited = _enroll(client, raw)
    assert limited.status_code == 429 and int(limited.headers["retry-after"]) >= 1


def test_a_device_credential_cannot_reach_admin_or_console_routes(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-scope@example.com")
    device = _device(_enroll(client, _make_token(client, owner)["token"]).json()["device_token"])
    for method, path in (
        ("GET", "/extension/devices"),
        ("GET", "/extension/devices/export.csv"),
        ("GET", "/extension/enrollment-tokens"),
        ("POST", "/extension/enrollment-tokens"),
        ("GET", "/extension/rollout"),
        ("GET", "/extension/health"),
        ("POST", "/extension/admin/removal-authorizations"),
        ("GET", "/auth/me"),
        ("GET", "/policies"),
        ("GET", "/account-identity/policy"),
    ):
        response = client.request(method, path, headers=device, json={} if method == "POST" else None)
        assert response.status_code == 403, (path, response.status_code, response.text)
        assert response.json()["detail"]["code"] == "device_route_not_allowed"
    # The same with the credential in its own header.
    header_only = {"X-Hawk-Device-Token": device["Authorization"].split(" ", 1)[1]}
    assert client.get("/extension/devices", headers=header_only).status_code == 403
    # A device of one tenant naming another tenant is refused.
    assert client.get("/extension/policy-sync", headers={**device, "X-Tenant-ID": "another"}).status_code == 403
    # The context holds deployments.view only.
    assert devices.DEVICE_PERMISSIONS == frozenset({"deployments.view"})


def test_heartbeat_upserts_the_device_and_refresh_rotates_the_credential(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-heartbeat@example.com")
    enrolled = _enroll(client, _make_token(client, owner)["token"]).json()
    device = _device(enrolled["device_token"])
    for version in ("v1", "v2"):
        beat = client.post("/extension/heartbeat", headers=device, json={**FACTS, "extension_version": "0.2.0", "policy_version": version, "reason": "alarm"})
        assert beat.status_code == 200, beat.text
        assert beat.json()["status"] == "online" and beat.json()["refresh_credential"] is False
    with test_env["SessionLocal"]() as db:
        rows = db.scalars(select(DeploymentEndpoint).where(DeploymentEndpoint.tenant_id == owner["tenant_id"])).all()
        assert len(rows) == 1
        assert rows[0].last_policy_version == "v2" and rows[0].extension_version == "0.2.0" and rows[0].last_heartbeat_at

    refreshed = client.post("/extension/device/refresh", headers=device)
    assert refreshed.status_code == 200, refreshed.text
    new_token = refreshed.json()["device_token"]
    assert new_token != enrolled["device_token"] and refreshed.json()["device_id"] == enrolled["device_id"]
    assert client.post("/extension/heartbeat", headers=device, json=FACTS).status_code == 401
    assert client.post("/extension/heartbeat", headers=_device(new_token), json=FACTS).status_code == 200
    # A signed-in person cannot use the refresh route.
    assert client.post("/extension/device/refresh", headers=_admin(owner)).status_code == 400


def test_signed_in_installs_send_heartbeats_too(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-signed-in@example.com")
    beat = client.post("/extension/heartbeat", headers=_admin(owner), json={**FACTS, "endpoint_id": "ep_signedin0001", "identity_source": ""})
    assert beat.status_code == 200, beat.text
    assert beat.json()["person"]["source"] == "signed_in" and beat.json()["person"]["user_id"] == owner["user_id"]


def test_revoked_devices_stop_and_cannot_enrol_again_until_restored(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-revoke-device@example.com")
    raw = _make_token(client, owner)["token"]
    enrolled = _enroll(client, raw).json()
    revoke = client.post(f"/extension/devices/{enrolled['device_id']}/revoke", headers=_admin(owner))
    assert revoke.status_code == 200 and revoke.json()["status"] == "revoked"
    assert client.get("/extension/policy-sync", headers=_device(enrolled["device_token"])).status_code == 401
    again = _enroll(client, raw)
    assert again.status_code == 403 and again.json()["detail"]["code"] == "device_revoked"
    assert client.post(f"/extension/devices/{enrolled['device_id']}/restore", headers=_admin(owner)).status_code == 200
    assert _enroll(client, raw).status_code == 200


def test_devices_list_summary_accounts_and_csv(test_env) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-list@example.com")
    raw = _make_token(client, owner)["token"]
    device = _device(_enroll(client, raw, profile_email="someone.else@example.com").json()["device_token"])
    _enroll(client, raw, endpoint_id="ep_mac0001", hostname="Janes-MacBook", serial_number="C02XG0FDH7JY", os_type="macos", browser_type="edge")
    with test_env["SessionLocal"]() as db:
        stale = DeploymentEndpoint(
            endpoint_id="ep_old0001", tenant_id=owner["tenant_id"], hostname="=cmd|calc", os_type="linux",
            first_seen_at=datetime.now(timezone.utc) - timedelta(days=30), last_seen_at=datetime.now(timezone.utc) - timedelta(days=9),
            status="active", metadata_json={"source_surface": "browser_extension"},
        )
        db.add(stale)
        db.commit()
    # A Claude account seen on the Windows laptop (the device's own telemetry).
    account = client.post("/telemetry/browser", headers=device, json={
        "event_type": "ai_account_detected", "action_taken": "personal:warn", "domain": "claude.ai", "url": "https://claude.ai/",
        "account_app": "claude", "account_email_domain": "gmail.com", "account_email_local_hash": "b" * 64,
        "account_workspace_type": "personal", "account_detection_method": "session_endpoint", "account_workspace_match": "unknown",
        "endpoint_id": FACTS["endpoint_id"], "hostname": FACTS["hostname"],
    })
    assert account.status_code == 200, account.text
    with test_env["SessionLocal"]() as db:
        observation = db.scalar(select(AIAccountObservation).where(AIAccountObservation.app == "claude"))
        assert observation.device_id == FACTS["endpoint_id"] and observation.hostname == FACTS["hostname"]
        assert observation.subject_key.startswith("email:") or observation.subject_key.startswith("endpoint:")

    listing = client.get("/extension/devices", headers=_admin(owner))
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["summary"]["installed"] == 3 and body["summary"]["active"] == 2 and body["summary"]["not_seen"] == 1
    assert body["summary"]["managed"] == 2
    laptop = next(d for d in body["devices"] if d["device_id"] == FACTS["endpoint_id"])
    assert laptop["serial_number"] == "5CD1234XYZ" and laptop["status"] == "online" and laptop["managed"] is True
    assert laptop["person"]["email"] == "someone.else@example.com" and laptop["person"]["mapped"] is False
    assert laptop["accounts"][0]["app"] == "claude" and laptop["accounts"][0]["classification"] == "personal"
    assert "Claude" in " ".join(laptop["ai_apps"])

    macs = client.get("/extension/devices", headers=_admin(owner), params={"os": "macos"}).json()["devices"]
    assert [d["hostname"] for d in macs] == ["Janes-MacBook"]
    assert [d["device_id"] for d in client.get("/extension/devices", headers=_admin(owner), params={"q": "c02xg"}).json()["devices"]] == ["ep_mac0001"]
    assert [d["device_id"] for d in client.get("/extension/devices", headers=_admin(owner), params={"status": "not_seen"}).json()["devices"]] == ["ep_old0001"]

    exported = client.get("/extension/devices/export.csv", headers=_admin(owner))
    assert exported.status_code == 200 and exported.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(exported.text)))
    assert rows[0] == devices.CSV_COLUMNS and len(rows) == 4
    # A host name a spreadsheet would run as a formula is kept as text.
    assert any(row[1] == "'=cmd|calc" for row in rows[1:])


def test_scripts_carry_the_forcelist_and_the_token_only_when_made(test_env, caplog) -> None:
    client = test_env["client"]
    owner = _owner(client, "rollout-scripts@example.com")
    template = client.get("/extension/rollout", headers=_admin(owner))
    assert template.status_code == 200, template.text
    body = template.json()
    assert body["tenantId"] == owner["tenant_id"] and body["tokens"]["state"] == "none"
    assert {g["id"] for g in body["guides"]} == {"intune", "gpo", "sccm", "jamf", "kandji", "linux", "google-admin"}
    assert rollout.MANAGED_DEVICE_NOTE in body["notes"]
    for key in ("windows", "macos", "linux"):
        assert rollout.TOKEN_PLACEHOLDER in body["scripts"][key]["text"]
        assert owner["tenant_id"] in body["scripts"][key]["text"]

    with caplog.at_level(logging.DEBUG):
        made = _make_token(client, owner)
        enrolled = _enroll(client, made["token"])
    raw = made["token"]
    scripts = made["scripts"]
    windows, macos, linux = scripts["windows"]["text"], scripts["macos"]["text"], scripts["linux"]["text"]
    for text in (windows, macos, linux):
        assert f"'{raw}'" in text
        assert "ExtensionInstallForcelist" in text
        assert rollout.TOKEN_PLACEHOLDER not in text  # the "no token" check is a pattern, not the placeholder
    assert "HKLM:\\SOFTWARE\\Policies\\Google\\Chrome" in windows and "Policies\\Microsoft\\Edge" in windows and "BraveSoftware" in windows
    assert "Win32_BIOS" in windows and "$env:COMPUTERNAME" in windows and "3rdparty\\extensions" in windows
    assert "IOPlatformSerialNumber" in macos and "scutil --get ComputerName" in macos and "LocalHostName" in macos
    for folder in rollout.LINUX_POLICY_DIRS:
        assert folder in linux
    assert "/sys/class/dmi/id/$1" in linux and "product_serial" in linux
    assert scripts["googleAdmin"]["text"].count(raw) == 1

    # The token is never logged or put in the audit log (its prefix only).
    assert raw not in caplog.text and enrolled.json()["device_token"] not in caplog.text
    with test_env["SessionLocal"]() as db:
        for entry in db.scalars(select(AuditLog)).all():
            assert raw not in str(entry.payload) and enrolled.json()["device_token"] not in str(entry.payload)
    # The template stays a template: the token is not in any later answer.
    assert raw not in client.get("/extension/rollout", headers=_admin(owner)).text
    assert client.get("/extension/rollout", headers=_admin(owner)).json()["tokens"]["state"] == "ready"


def test_public_script_templates_carry_no_tenant_or_token(test_env) -> None:
    client = test_env["client"]
    for name in ("hawk-ai-extension-rollout.ps1", "hawk-ai-extension-rollout.sh", "hawk-ai-extension-rollout-linux.sh"):
        response = client.get(f"/downloads/silent-rollout/{name}")
        assert response.status_code == 200, response.text
        assert rollout.TOKEN_PLACEHOLDER in response.text and rollout.TENANT_PLACEHOLDER in response.text
        assert "hket_" not in response.text
    assert client.get("/downloads/silent-rollout/other.sh").status_code == 404


def _run_linux_script(text: str, root: Path, *args: str) -> dict[str, dict]:
    """The Linux script, run for real with sh, writing into folders under root instead of /etc (and not as root)."""
    import json as _json
    import subprocess

    folders = [root / folder.strip("/") for folder in rollout.LINUX_POLICY_DIRS]
    script = text.replace(" ".join(rollout.LINUX_POLICY_DIRS), " ".join(str(folder) for folder in folders))
    script = script.replace('if [ "$(id -u)" -ne 0 ]; then', "if false; then")
    root.mkdir(parents=True, exist_ok=True)
    (root / "rollout.sh").write_text(script)
    subprocess.run(["sh", str(root / "rollout.sh"), *args], check=True, capture_output=True, timeout=30)
    return {str(folder): _json.loads((folder / "hawk-ai.json").read_text()) for folder in folders if (folder / "hawk-ai.json").exists()}


def test_scripts_without_a_tenant_leave_the_tenant_to_sign_in(tmp_path) -> None:
    # The public templates (GET /downloads/silent-rollout/...) wrote tenant_id "__HAWK_TENANT_ID__" into the managed
    # settings. The extension prefers the managed tenant over the one people sign in to, so after signing in in the
    # extension's options every policy sync was refused (403 "User not in tenant"), found in a real Chromium in 0.3.45.
    kwargs = dict(extension_id="a" * 32, update_url="https://hawk.example.com/api/downloads/extension-updates.xml", api_base_url="https://hawk.example.com/api")
    template = rollout.scripts(**kwargs, tenant_id=None, token=None)
    for folder, policy in _run_linux_script(template["linux"]["text"], tmp_path / "template").items():
        settings = policy["3rdparty"]["extensions"]["a" * 32]
        assert "tenant_id" not in settings and "enrollment_token" not in settings, folder
        assert settings["api_base_url"] == "https://hawk.example.com/api"
        assert policy["ExtensionInstallForcelist"] == ["a" * 32 + ";https://hawk.example.com/api/downloads/extension-updates.xml"]
    windows, macos = template["windows"]["text"], template["macos"]["text"]
    assert "if ($TenantId -like '__HAWK_*__') { $TenantId = '' }" in windows and "'tenant_id' = $TenantId;" in windows
    assert 'case "$TENANT_ID" in __HAWK_*__) TENANT_ID="" ;; esac' in macos
    assert 'if [ -n "$TENANT_ID" ]; then defaults write "$EXT" tenant_id' in macos

    named = rollout.scripts(**kwargs, tenant_id="tenant-1", token="hket" + "_" + "0" * 12 + "_" + "x" * 20)
    for folder, policy in _run_linux_script(named["linux"]["text"], tmp_path / "named").items():
        settings = policy["3rdparty"]["extensions"]["a" * 32]
        assert settings["tenant_id"] == "tenant-1" and settings["enrollment_token"].startswith("hket_"), folder
        assert settings["browser"] == ("edge" if "edge" in folder else "brave" if "brave" in folder else "chrome")


def test_a_template_filled_in_by_find_and_replace_enrols(tmp_path) -> None:
    # An administrator holding a token fills the downloaded template with a find-and-replace of the placeholders. The
    # scripts compared the value with the placeholder itself, so the replace changed the test too: the token counted as
    # "no token" and the computers installed the extension without enrolling (found running the Linux script for real).
    kwargs = dict(extension_id="a" * 32, update_url="https://hawk.example.com/api/downloads/extension-updates.xml", api_base_url="https://hawk.example.com/api")
    template = rollout.scripts(**kwargs, tenant_id=None, token=None)
    token = "hket" + "_" + "1" * 12 + "_" + "y" * 20
    fill = lambda text: text.replace(rollout.TOKEN_PLACEHOLDER, token).replace(rollout.TENANT_PLACEHOLDER, "tenant-7")  # noqa: E731
    for folder, policy in _run_linux_script(fill(template["linux"]["text"]), tmp_path / "linux").items():
        settings = policy["3rdparty"]["extensions"]["a" * 32]
        assert settings["enrollment_token"] == token and settings["tenant_id"] == "tenant-7", folder
    domains = _run_macos_script(fill(template["macos"]["text"]), tmp_path / "macos")
    chrome = next(values for domain, values in domains.items() if "com.google.Chrome.extensions" in domain)
    assert chrome["enrollment_token"] == token and chrome["tenant_id"] == "tenant-7"
    windows = fill(template["windows"]["text"])
    assert "if ($EnrollmentToken -like '__HAWK_*__') { $EnrollmentToken = '' }" in windows and f"$EnrollmentToken = '{token}'" in windows
    for text in (template["windows"]["text"], template["macos"]["text"], template["linux"]["text"]):
        # The only copies of the placeholders are the values themselves.
        assert text.count(rollout.TOKEN_PLACEHOLDER) == 1 and text.count(rollout.TENANT_PLACEHOLDER) == 1


_FAKE_DEFAULTS = r"""
import json, os, sys
store = os.environ["FAKE_PREFS"]

def path(domain):
    return os.path.join(store, domain.strip("/").replace("/", "_") + ".json")

def load(domain):
    try:
        return json.load(open(path(domain)))
    except FileNotFoundError:
        return {}

def save(domain, data):
    json.dump(data, open(path(domain), "w"))

if os.path.basename(sys.argv[0]) == "PlistBuddy":
    # PlistBuddy -c "Print :Key" FILE.plist, printed the way the real one prints an array; "Delete :Key:Sub".
    key, file = sys.argv[2].split(":", 1)[1], sys.argv[3]
    if sys.argv[2].startswith("Delete "):
        data = load(file[: -len(".plist")])
        *parents, last = key.split(":")
        node = data
        for part in parents:
            node = node.get(part, {})
        if last not in node:
            sys.exit(1)
        del node[last]
        save(file[: -len(".plist")], data)
        sys.exit(0)
    value = load(file[: -len(".plist")]).get(key)
    if value is None:
        sys.exit(1)
    print("Array {"); [print("    " + item) for item in value]; print("}")
    sys.exit(0)
verb, domain, args = sys.argv[1], sys.argv[2], sys.argv[3:]
data = load(domain)
if verb == "delete":
    if args[0] not in data:
        sys.exit(1)
    del data[args[0]]
elif verb == "write":
    key, kind, rest = args[0], args[1], args[2:]
    if kind == "-array":
        data[key] = list(rest)
    elif kind == "-array-add":
        data[key] = data.get(key, []) + list(rest)
    elif kind == "-dict-add":
        data.setdefault(key, {})[rest[0]] = rest[1]
    else:
        data[key] = rest[0]
save(domain, data)
"""


def _run_macos_script(text: str, root: Path, *args: str) -> dict[str, dict]:
    """The macOS script, run for real with sh against stand-ins for defaults and PlistBuddy that keep each managed
    preferences domain as JSON under root (this is not a Mac); returns domain -> values."""
    import json as _json
    import stat
    import subprocess
    import sys

    bin_dir, store = root / "bin", root / "prefs"
    bin_dir.mkdir(parents=True, exist_ok=True)
    store.mkdir(parents=True, exist_ok=True)
    for name in ("defaults", "PlistBuddy"):
        tool = bin_dir / name
        tool.write_text(f"#!{sys.executable}\n{_FAKE_DEFAULTS}")
        tool.chmod(tool.stat().st_mode | stat.S_IEXEC)
    script = text.replace('if [ "$(id -u)" -ne 0 ]; then', "if false; then")
    (root / "rollout.sh").write_text(script)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "PLISTBUDDY": str(bin_dir / "PlistBuddy"), "FAKE_PREFS": str(store)}
    subprocess.run(["sh", str(root / "rollout.sh"), *args], check=True, capture_output=True, timeout=30, env=env)
    return {f.stem: _json.loads(f.read_text()) for f in store.glob("*.json")}


def test_the_macos_script_replaces_an_entry_for_an_earlier_server_and_keeps_other_extensions(tmp_path) -> None:
    # The macOS script added this extension's forcelist entry only if none named it, so after moving the server to a
    # new address the browser kept fetching updates from the old one. It now replaces it and leaves other entries alone.
    ext = "a" * 32
    old = rollout.scripts(extension_id=ext, update_url="https://old.example.com/api/downloads/extension-updates.xml", api_base_url="https://old.example.com/api", tenant_id="t1", token=None)
    root = tmp_path / "mac"
    first = _run_macos_script(old["macos"]["text"], root)
    chrome = next(k for k in first if k.endswith("com.google.Chrome"))
    assert first[chrome]["ExtensionInstallForcelist"] == [f"{ext};https://old.example.com/api/downloads/extension-updates.xml"]

    # Another extension an admin force-installs, then the server moves.
    store = root / "prefs" / f"{chrome}.json"
    data = __import__("json").loads(store.read_text())
    data["ExtensionInstallForcelist"].append("b" * 32 + ";https://clients2.google.com/service/update2/crx")
    store.write_text(__import__("json").dumps(data))
    new = rollout.scripts(extension_id=ext, update_url="https://new.example.com/api/downloads/extension-updates.xml", api_base_url="https://new.example.com/api", tenant_id="t1", token=None)
    second = _run_macos_script(new["macos"]["text"], root)
    assert second[chrome]["ExtensionInstallForcelist"] == [
        f"{ext};https://new.example.com/api/downloads/extension-updates.xml",
        "b" * 32 + ";https://clients2.google.com/service/update2/crx",
    ]
    settings = second[f"{chrome}.extensions.{ext}"]
    assert settings["api_base_url"] == "https://new.example.com/api" and settings["tenant_id"] == "t1"
    # Running it again changes nothing.
    assert _run_macos_script(new["macos"]["text"], root)[chrome]["ExtensionInstallForcelist"] == second[chrome]["ExtensionInstallForcelist"]


def test_script_values_that_could_break_out_are_refused() -> None:
    with pytest.raises(ValueError):
        rollout.scripts(extension_id="a" * 32, update_url="https://x/u.xml", api_base_url="https://x/api'; rm -rf /", tenant_id="t", token=None)


def test_scripts_write_block_ai_sites_when_unprotected_off_by_default() -> None:
    import json as _json

    kwargs = dict(extension_id="a" * 32, update_url="https://x/u.xml", api_base_url="https://x/api", tenant_id="t", token=None)
    off = rollout.scripts(**kwargs)
    assert "Set-ItemProperty -Path $Policy -Name 'block_ai_sites_when_unprotected' -Value $BlockAiSitesWhenUnprotected" in off["windows"]["text"]
    assert "$BlockAiSitesWhenUnprotected = 0" in off["windows"]["text"]
    assert 'defaults write "$EXT" block_ai_sites_when_unprotected -bool "$BLOCK_AI_SITES_WHEN_UNPROTECTED"' in off["macos"]["text"]
    assert "BLOCK_AI_SITES_WHEN_UNPROTECTED=false" in off["macos"]["text"]
    assert '"block_ai_sites_when_unprotected": $BLOCK_AI_SITES_WHEN_UNPROTECTED' in off["linux"]["text"]
    assert "BLOCK_AI_SITES_WHEN_UNPROTECTED=false" in off["linux"]["text"]
    assert _json.loads(off["googleAdmin"]["text"])["block_ai_sites_when_unprotected"] == {"Value": False}

    on = rollout.scripts(**kwargs, block_ai_sites_when_unprotected=True)
    assert "$BlockAiSitesWhenUnprotected = 1" in on["windows"]["text"]
    assert "BLOCK_AI_SITES_WHEN_UNPROTECTED=true" in on["macos"]["text"]
    assert "BLOCK_AI_SITES_WHEN_UNPROTECTED=true" in on["linux"]["text"]
    assert _json.loads(on["googleAdmin"]["text"])["block_ai_sites_when_unprotected"] == {"Value": True}

    schema = _json.loads((Path(__file__).resolve().parents[3] / "extension" / "managed_schema.json").read_text())
    assert schema["properties"]["block_ai_sites_when_unprotected"] == {**schema["properties"]["block_ai_sites_when_unprotected"], "type": "boolean", "default": False}


def test_firmware_placeholders_are_not_kept_as_a_serial_or_an_asset_tag() -> None:
    """Many PCs ship 'To be filled by O.E.M.' or 'Default string' in both fields. As a serial it would merge unrelated
    machines into one device; as an asset tag it filled the inventory with noise (the Windows script only cleaned the serial)."""

    for placeholder in ("To be filled by O.E.M.", "Default string", "No Asset Tag", "Asset-1234567890", " 0 ", "Chassis Serial Number"):
        facts = devices.normalize_facts({"serial_number": placeholder, "asset_tag": placeholder, "hostname": "PC-01"})
        assert facts["serial_number"] is None and facts["asset_tag"] is None, placeholder
    facts = devices.normalize_facts({"serial_number": "PF3ABC12", "asset_tag": "IT-00417"})
    assert facts["serial_number"] == "PF3ABC12" and facts["asset_tag"] == "IT-00417"

    windows = rollout.windows_powershell(
        extension_id="a" * 32, update_url="https://hawk.example.com/api/extension/update.xml",
        api_base_url="https://hawk.example.com", tenant_id="t-1", token="tok_1",
    )
    assert "if ($AssetTag -in @('0', 'Default string', 'To be filled by O.E.M.', 'No Asset Tag', 'Asset-1234567890')) { $AssetTag = '' }" in windows


def test_the_rollout_page_says_what_the_computers_need_for_a_silent_install() -> None:
    """Chrome and Edge ignore a force-install from outside their store on unmanaged computers, and refuse an update
    server they cannot trust over HTTPS: both looked like 'the script ran but nothing happened'."""

    notes = rollout.rollout_notes(api_base_url="https://hawk.example.com", self_signed=False)
    assert notes == [rollout.MANAGED_DEVICE_NOTE] and "Intune" in notes[0] and "chrome://policy" in notes[0]
    assert rollout.rollout_notes(api_base_url="https://10.0.0.5:8443", self_signed=True)[1] == rollout.HTTPS_NOTE
    assert rollout.rollout_notes(api_base_url="http://10.0.0.5:8000", self_signed=True)[1] == rollout.PLAIN_HTTP_NOTE


def test_policy_sync_names_the_extension_this_server_offers(test_env, monkeypatch) -> None:
    # The extension asks Chrome to update at once when this is newer than itself (extension/src/update-nudge.ts):
    # Chrome's own check of the update feed runs only every few hours.
    from types import SimpleNamespace

    from app.services import extension_downloads

    client = test_env["client"]
    owner = _owner(client, "nudge-owner@example.com")
    device = _device(_enroll(client, _make_token(client, owner)["token"], tenant_id=owner["tenant_id"]).json()["device_token"])
    monkeypatch.setattr(extension_downloads, "load_release", lambda: None)
    assert client.get("/extension/policy-sync", headers=device).json()["extension_version"] is None
    monkeypatch.setattr(extension_downloads, "load_release", lambda: SimpleNamespace(version="0.3.51", signed=False))
    assert client.get("/extension/policy-sync", headers=device).json()["extension_version"] is None  # no update feed
    monkeypatch.setattr(extension_downloads, "load_release", lambda: SimpleNamespace(version="0.3.51", signed=True))
    assert client.get("/extension/policy-sync", headers=device).json()["extension_version"] == "0.3.51"

    def broken():
        raise OSError("release folder unreadable")

    monkeypatch.setattr(extension_downloads, "load_release", broken)
    sync = client.get("/extension/policy-sync", headers=device)
    assert sync.status_code == 200 and sync.json()["extension_version"] is None


def test_the_scripts_remove_hawk_ai_and_leave_other_extensions(tmp_path) -> None:
    # Ending a trial or retiring a computer: the same script, run with "uninstall" (-Uninstall on Windows), takes
    # Hawk AI's policy away, and the browsers then remove the extension (checked in a real Chromium: about 10 s).
    import json as _json

    ext, other = "a" * 32, "b" * 32 + ";https://clients2.google.com/service/update2/crx"
    made = rollout.scripts(extension_id=ext, update_url="https://hawk.example.com/api/downloads/extension-updates.xml", api_base_url="https://hawk.example.com/api", tenant_id="t1", token="hket" + "_" + "2" * 12 + "_" + "z" * 20)

    linux = tmp_path / "linux"
    assert len(_run_linux_script(made["linux"]["text"], linux)) == len(rollout.LINUX_POLICY_DIRS)
    assert _run_linux_script(made["linux"]["text"], linux, "uninstall") == {}

    mac = tmp_path / "mac"
    installed = _run_macos_script(made["macos"]["text"], mac)
    chrome = next(k for k in installed if k.endswith("com.google.Chrome"))
    store = mac / "prefs" / f"{chrome}.json"
    data = _json.loads(store.read_text())
    data["ExtensionInstallForcelist"].append(other)
    data["ExtensionSettings"]["b" * 32] = "<dict/>"
    store.write_text(_json.dumps(data))
    # Jamf passes its own three arguments first: "uninstall" is found among them (Parameter 4).
    removed = _run_macos_script(made["macos"]["text"], mac, "/", "mac-01", "admin", "uninstall")
    assert removed[chrome]["ExtensionInstallForcelist"] == [other]
    assert removed[chrome]["ExtensionSettings"] == {"b" * 32: "<dict/>"}
    edge = next(k for k in removed if k.endswith("com.microsoft.Edge"))
    assert "ExtensionInstallForcelist" not in removed[edge] and ext not in removed[edge].get("ExtensionSettings", {})
    assert 'rm -f "/Library/Managed Preferences/$DOMAIN.extensions.$EXTENSION_ID.plist"' in made["macos"]["text"]

    windows = made["windows"]["text"]
    assert "param([switch]$Uninstall = $false)" in windows
    assert '-like "$ExtensionId;*") { Remove-ItemProperty' in windows
    assert "$Settings.PSObject.Properties.Remove($ExtensionId)" in windows
    assert 'Remove-Item -Path $Own -Recurse -Force' in windows
