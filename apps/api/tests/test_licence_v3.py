"""Licence v3 (https://docs.cyquake.com/t/licence): licensed users, the six modules, the grace period and the owner's generator.

Real licences, module gate and licensed-user cap (the ``real_licence`` marker keeps conftest from patching them out),
signed with a keypair made for each test and trusted through HAWK_ACTIVATION_TEST_KEY under pytest only. The
generator (tools/hawk_licence.py) is tested with a throwaway key put in place of its built-in issuer key.
"""

from __future__ import annotations

import base64
import csv
import importlib.util
import io
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.core import module_gate
from app.db.models.audit import AuditLog
from app.db.models.licence_usage import LicenceUser
from app.db.models.tenant import Tenant
from app.db.session import Base
from app.services import activation_service, licence_usage_service
from app.services.activation_service import ActivationStore, check_licence, licence_from_file

from test_activation_licence import (  # noqa: F401 - fixtures
    b64url,
    clock,
    env,
    installation_id,
    key,
    licence_file,
    make_licence,
    ms,
    owner_headers,
    public_key_of,
    upload,
)


pytestmark = pytest.mark.real_licence

ALL = {"discover": True, "browser": True, "govern": True, "gateway": True, "redteam": True, "deceive": True}
NONE = {module: False for module in ALL}
#: A v2 licence ("every module on") predates Deceive (HK-00.03.82) and does not include it.
V2 = {**ALL, "deceive": False}


def v3(private_key, installation: str, **payload) -> str:
    fields = {"v": 3, "maxUsers": 50, "modules": ALL, **payload}
    return make_licence(private_key, installation, prefix="HK3", **fields)


def v3_file(code: str) -> bytes:
    return json.dumps({"format": "hawkai-licence", "v": 3, "licence": code}).encode()


# ---- The v3 format -----------------------------------------------------------------------------------------------


def test_a_v3_licence_reads_its_users_and_modules(key):
    modules = {**ALL, "gateway": False, "redteam": False}
    result = check_licence(v3(key, "HK-A", maxUsers=250, modules=modules), now=ms("2026-12-01T00:00:00"), installation_id="hk-a")
    assert result["valid"] is True and result["version"] == 3
    assert result["licensedUsers"] == 250 and result["maxUsers"] == 250
    assert result["memberCap"] is None
    assert result["modules"] == modules
    assert result["scopes"] == ["product"]


def test_v3_scopes_may_be_left_out_and_tenants_stay_compatible(key):
    payload = {"v": 3, "id": "x1", "org": "Acme", "installationId": "HK-A", "maxUsers": 5, "modules": ALL, "issued": "2026-11-01T00:00:00.000Z", "expires": "2027-11-01T00:00:00.000Z"}
    head = f"HK3.{b64url(json.dumps(payload).encode())}"
    assert check_licence(f"{head}.{b64url(key.sign(head.encode()))}", now=0)["valid"] is True
    tenants = check_licence(v3(key, "HK-A", scopes=["product", "tenants"], maxTenants=4), now=0)
    assert tenants["valid"] is True and tenants["maxTenants"] == 4 and tenants["memberCap"] is None


def test_malformed_v3_payloads_are_not_valid(key):
    for payload in (
        {"maxUsers": None},
        {"maxUsers": 0},
        {"maxUsers": "5"},
        {"modules": None},
        {"modules": ["discover"]},
        {"modules": {**ALL, "unknown": True}},
        {"modules": {**ALL, "browser": "yes"}},
        {"v": 2},
        {"scopes": ["product", "tenants"]},
    ):
        assert check_licence(v3(key, "HK-A", **payload), now=0)["valid"] is False, payload
    # A module left out is off.
    assert check_licence(v3(key, "HK-A", modules={"discover": True}), now=0)["modules"] == {
        "discover": True, "browser": False, "govern": False, "gateway": False, "redteam": False, "deceive": False,
    }


def test_v3_tamper_another_key_expiry_and_wrong_installation(key):
    code = v3(key, "HK-A")
    prefix, payload, signature = code.split(".")
    changed = json.loads(base64.urlsafe_b64decode(payload + "=="))
    changed["maxUsers"] = 5000
    assert check_licence(f"{prefix}.{b64url(json.dumps(changed).encode())}.{signature}", now=0)["reason"] == activation_service.NOT_VALID
    # A v2 head relabelled HK3 (or the other way) does not verify: the prefix is signed.
    assert check_licence("HK2" + code[3:], now=0)["valid"] is False
    assert check_licence(v3(Ed25519PrivateKey.generate(), "HK-A"), now=0)["reason"] == activation_service.NOT_VALID
    expired = check_licence(v3(key, "HK-A", expires="2027-01-01T00:00:00.000Z"), now=ms("2027-01-02T00:00:00"))
    assert expired["valid"] is False and expired["expired"] is True
    wrong = check_licence(code, now=0, installation_id="HK-B")
    assert wrong["valid"] is False and wrong["wrongInstallation"] is True


def test_v2_licences_still_load_with_every_module_and_no_user_cap(key):
    code = make_licence(key, "HK-A", scopes=["product", "tenants"], maxTenants=3, maxUsers=25)
    result = check_licence(code, now=0)
    assert result["valid"] is True and result["version"] == 2
    assert result["modules"] == V2
    assert result["licensedUsers"] is None
    # The v2 cap on each tenant's console users still applies.
    assert result["memberCap"] == 25


def test_the_v3_file_is_read(key):
    code = v3(key, "HK-A")
    assert licence_from_file(v3_file(code), "acme.hawkai") == (code, "")


def test_the_product_carries_the_modules_and_licensed_users(key):
    store = ActivationStore()
    unlicensed = store.product(ms("2026-11-25T12:00:00"))
    assert unlicensed["active"] is False and unlicensed["modules"] == NONE and unlicensed["licensedUsers"] is None
    code = v3(key, store.installation_id, maxUsers=12, modules={**ALL, "redteam": False})
    result = store.check(code, now=ms("2026-11-25T13:00:00"))
    assert result["valid"], result
    store.record(result, "owner@example.com")
    product = store.product(ms("2026-11-25T14:00:00"))
    assert product["active"] is True and product["modules"]["redteam"] is False and product["licensedUsers"] == 12
    assert store.tenants(ms("2026-11-25T14:00:00")) is None
    # Expired: no module (the licence gate answers first anyway).
    expired = store.product(ms("2028-01-01T00:00:00"))
    assert expired["reason"] == "expired" and expired["modules"] == NONE and expired["licensedUsers"] is None


def test_an_older_v3_licence_does_not_undo_a_newer_one(key):
    store = ActivationStore()
    store.product(ms("2026-11-25T12:00:00"))
    newer = store.check(v3(key, store.installation_id, id="n1", issued="2026-11-20T00:00:00.000Z"), now=ms("2026-11-25T13:00:00"))
    store.record(newer)
    older = store.check(v3(key, store.installation_id, id="o1", issued="2026-11-10T00:00:00.000Z", maxUsers=9999), now=ms("2026-11-25T13:00:00"))
    assert older["valid"] is False and "issued before the one in force" in older["reason"]
    # A v2 licence issued before a v3 one is refused just the same.
    v2 = store.check(make_licence(key, store.installation_id, id="v2old", issued="2026-11-01T00:00:00.000Z"), now=ms("2026-11-25T13:00:00"))
    assert v2["valid"] is False


# ---- Module gating -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "module"),
    [
        ("/discovery/assets", "discover"),
        ("/quickscan/runs", "discover"),
        ("/shadow-ai/entities", "discover"),
        ("/ai-tools-usage", "discover"),
        ("/extension/health", "browser"),
        ("/telemetry/browser", "browser"),
        ("/account-identity/policy", "browser"),
        ("/ai-connector-policy", "browser"),
        ("/policies", "govern"),
        ("/compliance/packs", "govern"),
        ("/trust-center/summary", "govern"),
        ("/llm-gateway/request", "gateway"),
        ("/openai-compatible/v1/chat/completions", "gateway"),
        ("/output-guardrails/check", "gateway"),
        ("/ai-systems/abc/app-keys", "gateway"),
        ("/simulations", "redteam"),
        ("/validation/red-team", "redteam"),
        ("/continuous-assurance/status", "redteam"),
    ],
)
def test_each_module_owns_its_routes(path, module):
    assert module_gate.module_for_path(path) == module


@pytest.mark.parametrize(
    "path",
    ["/auth/me", "/iam/people", "/licence/status", "/licence/usage", "/health", "/settings/general", "/audit", "/ai-systems",
     "/ai-systems/abc", "/dashboard/command-center", "/downloads/extension-updates.xml", "/extension/policy-sync",
     "/extension/status", "/findings", "/setup", "/policiesx"],
)
def test_core_routes_belong_to_no_module(path):
    assert module_gate.module_for_path(path) is None


def _licensed(env, **payload) -> dict[str, str]:
    client = env["client"]
    headers = owner_headers(env)
    ours = installation_id(env)
    response = upload(client, headers, v3_file(v3(env["key"], ours, **payload)))
    assert response.status_code == 200, response.text
    return headers


@pytest.mark.parametrize("module", activation_service.MODULES)
def test_a_module_not_licensed_answers_403_and_core_stays_open(env, module):
    client = env["client"]
    headers = _licensed(env, modules={**ALL, module: False})
    probe = {
        "discover": "/quickscan/runs",
        "browser": "/extension/health",
        "govern": "/policies",
        "gateway": "/llm-gateway/config",
        "redteam": "/simulations",
        "deceive": "/deception/summary",
    }[module]
    refused = client.get(probe, headers=headers)
    assert refused.status_code == 403
    assert refused.json()["module_not_licensed"] == module
    for core in ("/auth/me", "/licence/status", "/licence/usage", "/health"):
        assert client.get(core, headers=headers).status_code == 200, core
    me = client.get("/auth/me", headers=headers).json()
    assert me["modules"][module] is False
    # The other modules answer as usual (whatever the route then says, it is not the gate's 403).
    other = next(m for m in activation_service.MODULES if m != module)
    other_probe = {"discover": "/quickscan/runs", "browser": "/extension/health", "govern": "/policies", "gateway": "/llm-gateway/config", "redteam": "/simulations", "deceive": "/deception/summary"}[other]
    assert "module_not_licensed" not in (client.get(other_probe, headers=headers).text or "")


def test_the_extension_goes_inert_when_the_browser_module_is_off(env):
    client = env["client"]
    headers = _licensed(env, modules={**ALL, "browser": False})
    sync = client.get("/extension/policy-sync", headers=headers)
    assert sync.status_code == 200, sync.text
    assert sync.json()["licence"]["inert"] is True
    assert sync.json()["licence"]["licensed"] is True
    assert client.post("/telemetry/browser/interaction-eval", headers=headers, json={"prompt_preview_redacted": "x"}).json()["module_not_licensed"] == "browser"


def test_no_module_is_on_without_a_licence(env):
    client = env["client"]
    headers = owner_headers(env)
    assert client.get("/auth/me", headers=headers).json()["modules"] == NONE
    # The extension's policy sync is refused by the licence gate, as every other route.
    sync = client.get("/extension/policy-sync", headers=headers)
    assert sync.status_code == 503 and sync.json()["deactivated"] is True and sync.json()["reason"] == "no_licence"


def test_every_module_is_on_with_a_v2_licence(env):
    """Every module a v2 licence knew about; Deceive (a paid module added after v2) needs a v3 licence that names it."""
    client = env["client"]
    headers = owner_headers(env)
    assert upload(client, headers, licence_file(make_licence(env["key"], installation_id(env)))).status_code == 200
    assert client.get("/auth/me", headers=headers).json()["modules"] == V2
    assert client.get("/extension/policy-sync", headers=headers).json()["licence"] == {
        "licensed": True, "reason": None, "message": None, "inert": False, "modules": V2,
    }
    refused = client.get("/deception/summary", headers=headers)
    assert refused.status_code == 403 and refused.json()["module_not_licensed"] == "deceive"


# ---- Counting the licensed users ---------------------------------------------------------------------------------

T0 = datetime(2027, 1, 1, 9, 0, tzinfo=timezone.utc)


@pytest.fixture()
def db(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'usage.sqlite3'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autocommit=False, autoflush=False)()
    session.add(Tenant(name="Acme", slug="acme", is_active=True))
    session.commit()
    mails: list[tuple[list[str], str, str]] = []
    monkeypatch.setattr(licence_usage_service, "deliver", lambda addresses, subject, text: mails.append((addresses, subject, text)))
    session.mails = mails  # type: ignore[attr-defined]
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def admit(db, n: int, at: datetime, cap, source: str = "browser"):
    decision = licence_usage_service.admit(db, email=f"person{n}@acme.example", user_id=None, source=source, at=at, cap=cap)
    db.commit()
    return decision


def test_distinct_people_are_counted_once_over_a_rolling_30_days(db):
    for _ in range(3):
        for n in range(4):
            assert admit(db, n, T0, None).licensed
    assert licence_usage_service.used(db, T0) == 4
    # Email case does not make another person.
    licence_usage_service.admit(db, email="PERSON0@ACME.EXAMPLE", at=T0, cap=None)
    assert licence_usage_service.used(db, T0) == 4
    # Two of them come back on day 20; on day 31 only those two are counted.
    admit(db, 0, T0 + timedelta(days=20), None)
    admit(db, 1, T0 + timedelta(days=20), None)
    assert licence_usage_service.used(db, T0 + timedelta(days=31)) == 2
    assert licence_usage_service.used(db, T0 + timedelta(days=51)) == 0


def test_service_identities_and_people_without_identity_are_not_counted(db):
    class Service:
        is_service_account = True

    class Person:
        is_service_account = False

    assert licence_usage_service.is_person(Service()) is False
    assert licence_usage_service.is_person(Person()) is True
    assert licence_usage_service.is_person(None) is False
    assert licence_usage_service.admit(db, email="", user_id=None, at=T0, cap=1).licensed is True
    assert licence_usage_service.used(db, T0) == 0


def test_console_admins_are_counted_only_when_they_use_ai(env):
    client = env["client"]
    headers = _licensed(env)
    for path in ("/auth/me", "/licence/status", "/extension/policy-sync"):
        assert client.get(path, headers=headers).status_code == 200
    # The extension's heartbeat is not AI use either.
    client.post("/telemetry/browser", headers=headers, json={"event_type": "extension_health_status", "domain": "chatgpt.com", "status": "healthy"})
    with env["db"]() as session:
        assert session.scalar(select(LicenceUser).limit(1)) is None


def test_the_grace_period_admits_10_percent_more_for_7_days_then_refuses(db):
    cap = 10
    for n in range(10):
        assert admit(db, n, T0, cap).licensed
    assert licence_usage_service.status(db, T0, cap=cap)["level"] == "near"
    assert db.mails == []
    # The 11th person (10% of 10, rounded up = 1 more) is admitted and the grace period starts: admins are told.
    assert admit(db, 10, T0 + timedelta(hours=1), cap).licensed
    status = licence_usage_service.status(db, T0 + timedelta(hours=1), cap=cap)
    assert status["level"] == "grace" and status["over"] == 1 and status["grace"]["active"] is True
    assert status["grace"]["since"].startswith("2027-01-01T10:00")
    assert status["grace"]["ends"].startswith("2027-01-08T10:00")
    assert len(db.mails) == 1 and "more people are using AI" in db.mails[0][1]
    assert db.scalar(select(AuditLog).where(AuditLog.action == "licence.usage.over_cap")) is not None
    # The 12th is beyond the extra 10%: refused at once, and not counted.
    refused = admit(db, 11, T0 + timedelta(hours=2), cap)
    assert refused.licensed is False and refused.reason == "licence_full"
    assert refused.message == "Your organisation's Hawk AI licence is full — contact your administrator."
    assert licence_usage_service.used(db, T0 + timedelta(hours=2)) == 11
    # Within the 7 days the 11th keeps working; after them it is refused, the first 10 keep working.
    assert admit(db, 10, T0 + timedelta(days=6), cap).licensed
    after = T0 + timedelta(days=7, hours=2)
    assert admit(db, 10, after, cap).licensed is False
    for n in range(10):
        assert admit(db, n, after, cap).licensed, n
    assert licence_usage_service.status(db, after, cap=cap)["level"] == "over"
    assert db.scalar(select(AuditLog).where(AuditLog.action == "licence.usage.grace_ended")) is not None
    # A new person is refused too.
    assert admit(db, 50, after, cap).licensed is False


def test_the_grace_period_resets_once_usage_is_back_within_the_licence(db):
    cap = 10
    for n in range(11):
        admit(db, n, T0 + timedelta(minutes=n), cap)
    assert licence_usage_service.status(db, T0, cap=cap)["grace"]["active"] is True
    # Only the first 10 keep using AI; the 11th's last use ages out after 30 days.
    later = T0 + timedelta(days=20)
    for n in range(10):
        admit(db, n, later, cap)
    reset_at = T0 + timedelta(days=31)
    licence_usage_service.refresh(db, reset_at, cap=cap)
    db.commit()
    status = licence_usage_service.status(db, reset_at, cap=cap)
    assert status["used"] == 10 and status["grace"]["since"] is None and status["level"] == "near"
    assert db.scalar(select(AuditLog).where(AuditLog.action == "licence.usage.grace_reset")) is not None
    # Going over again starts a new 7-day grace period.
    assert admit(db, 10, reset_at, cap).licensed
    assert licence_usage_service.status(db, reset_at, cap=cap)["grace"]["since"].startswith("2027-02-01")


def test_first_come_first_served_by_the_current_stretch_of_use(db):
    cap = 2
    for n in range(3):
        admit(db, n, T0 + timedelta(minutes=n), cap)
    after = T0 + timedelta(days=8)
    # Person 0 and 1 came first: they keep working; person 2 (in the extra) is refused after the grace period.
    assert [admit(db, n, after, cap).licensed for n in range(3)] == [True, True, False]
    assert licence_usage_service.check(db, email="person2@acme.example", at=after, cap=cap).licensed is False
    assert licence_usage_service.check(db, email="person0@acme.example", at=after, cap=cap).licensed is True


def test_no_cap_means_everyone_is_licensed_but_still_counted(db):
    for n in range(30):
        assert admit(db, n, T0, None).licensed
    status = licence_usage_service.status(db, T0, cap=None)
    assert status["cap"] is None and status["used"] == 30 and status["level"] == "ok"


def test_the_view_trend_inactive_and_csv(db, monkeypatch):
    monkeypatch.setattr(activation_service, "licensed_user_cap", lambda now=None: 5)
    admit(db, 0, T0, 5)
    admit(db, 1, T0 + timedelta(days=20), 5)
    at = T0 + timedelta(days=40)
    admit(db, 2, at, 5)
    licence_usage_service.snapshot(db, T0, cap=5)
    db.commit()
    view = licence_usage_service.view(db, at)
    db.commit()
    assert view["usage"]["used"] == 2 and view["usage"]["available"] == 3
    assert [p["email"] for p in view["inactive"]] == ["person0@acme.example"]
    assert [p["email"] for p in view["quiet"]] == ["person1@acme.example"]
    assert [d["day"] for d in view["trend"]] == ["2027-01-01", "2027-02-10"]
    rows = list(csv.reader(io.StringIO(licence_usage_service.export_csv(db, at))))
    assert rows[0] == list(licence_usage_service.CSV_COLUMNS)
    assert {r[0] for r in rows[1:]} == {"person0@acme.example", "person1@acme.example", "person2@acme.example"}
    assert licence_usage_service._csv_safe("=cmd()") == "'=cmd()"


# ---- The extension and the gateway are told ----------------------------------------------------------------------


def test_the_extension_is_told_its_person_is_not_licensed_after_the_grace_period(env):
    client = env["client"]
    headers = _licensed(env, maxUsers=1)
    me = client.get("/auth/me", headers=headers).json()
    with env["db"]() as session:
        # Someone else took the one seat, and a second person the 10% extra, more than 7 days ago.
        start = licence_usage_service.now() - timedelta(days=8)
        licence_usage_service.admit(session, email="first@acme.example", at=start - timedelta(minutes=1), cap=1)
        licence_usage_service.admit(session, email="second@acme.example", at=start, cap=1)
        licence_usage_service.admit(session, email="first@acme.example", at=licence_usage_service.now(), cap=1)
        session.commit()
    sync = client.get("/extension/policy-sync", headers=headers).json()["licence"]
    assert sync["licensed"] is False and sync["reason"] == "licence_full"
    assert sync["message"] == "Your organisation's Hawk AI licence is full — contact your administrator."
    refused = client.post("/telemetry/browser/interaction-eval", headers=headers, json={"prompt_preview_redacted": "hello", "user_email": me["email"]})
    assert refused.status_code == 403
    assert refused.json()["detail"] == {"licensed": False, "reason": "licence_full", "message": sync["message"]}
    gateway = client.post("/llm-gateway/request", headers=headers, json={"prompt": "hi"})
    assert gateway.status_code == 403 and gateway.json()["detail"]["licensed"] is False
    # The admins see it: the usage page and the banner.
    usage = client.get("/licence/usage", headers=headers).json()["usage"]
    assert usage["level"] == "over" and usage["cap"] == 1
    assert client.get("/auth/me", headers=headers).json()["licence"]["usage"]["level"] == "over"
    exported = client.get("/licence/usage.csv", headers=headers)
    assert exported.status_code == 200 and "first@acme.example" in exported.text


def test_the_person_using_ai_is_counted_through_the_api(env):
    client = env["client"]
    headers = _licensed(env, maxUsers=10)
    client.post("/telemetry/browser/interaction-eval", headers=headers, json={"prompt_preview_redacted": "hello"})
    with env["db"]() as session:
        rows = session.scalars(select(LicenceUser)).all()
        assert [(r.person_key, r.last_source) for r in rows] == [("owner@example.com", "browser")]
    usage = client.get("/licence/usage", headers=headers).json()
    assert usage["usage"]["used"] == 1 and usage["usage"]["available"] == 9


# ---- The generator ------------------------------------------------------------------------------------------------

TOOL = Path(__file__).resolve().parents[3] / "tools" / "hawk_licence.py"


@pytest.fixture()
def tool(monkeypatch, key):
    spec = importlib.util.spec_from_file_location("hawk_licence_under_test", TOOL)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    # The throwaway key stands in for the owner's: never the real one.
    monkeypatch.setattr(module, "ISSUER_KEYS", [public_key_of(key)])
    yield module
    sys.modules.pop(spec.name, None)


@pytest.fixture()
def pem(tmp_path, key):
    path = tmp_path / "owner.pem"
    path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    return str(path)


NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def test_the_generator_makes_a_licence_hawk_ai_accepts(tool, pem, tmp_path, key):
    request = tmp_path / "acme.hawkai-request"
    request.write_text(json.dumps({"format": "hawkai-licence-request", "v": 1, "installationId": "HK-ABCD-EFGH-JKLM-NPQR", "organisation": "Acme Corp"}))
    out = tmp_path / "acme.hawkai"
    printed = io.StringIO()
    assert tool.run(["--key", pem, "--request", str(request), "--users", "250", "--expires", "2027-12-31", "--modules", "discover,browser", "--out", str(out)], now=NOW, out=printed) == 0
    code, problem = licence_from_file(out.read_bytes(), out.name)
    assert problem == ""
    result = check_licence(code, now=ms("2027-06-01T00:00:00"), installation_id="HK-ABCD-EFGH-JKLM-NPQR")
    assert result["valid"] is True and result["version"] == 3
    assert result["org"] == "Acme Corp" and result["licensedUsers"] == 250
    assert result["modules"] == {"discover": True, "browser": True, "govern": False, "gateway": False, "redteam": False, "deceive": False}
    # It works through the expiry day (UTC).
    assert result["expires"] == "2028-01-01T00:00:00.000Z"
    assert "Licensed users:   250" in printed.getvalue()
    # The private key is never written anywhere.
    assert "PRIVATE" not in out.read_text()
    inspected = io.StringIO()
    assert tool.run(["--inspect", str(out)], now=NOW, out=inspected) == 0
    assert "Modules:          discover on, browser on, govern off, gateway off, redteam off, deceive off" in inspected.getvalue()


def test_the_generator_refuses_another_key_bad_input_and_overwriting(tool, pem, tmp_path):
    other = tmp_path / "other.pem"
    other.write_bytes(Ed25519PrivateKey.generate().private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    base = ["--installation-id", "HK-A", "--org", "Acme", "--users", "10", "--expires", "2027-12-31"]
    with pytest.raises(tool.LicenceError, match="not the owner's"):
        tool.run(["--key", str(other), *base, "--out", str(tmp_path / "x.hawkai")], now=NOW, out=io.StringIO())
    assert not (tmp_path / "x.hawkai").exists()
    for extra, message in (
        (["--modules", "discover,teleport"], "Unknown module"),
        (["--users", "0"], "at least 1"),
        (["--expires", "2020-01-01"], "in the past"),
        (["--expires", "31/12/2027"], "YYYY-MM-DD"),
    ):
        with pytest.raises(tool.LicenceError, match=message):
            tool.run(["--key", pem, *base, *extra, "--out", str(tmp_path / "y.hawkai")], now=NOW, out=io.StringIO())
    out = tmp_path / "z.hawkai"
    tool.run(["--key", pem, *base, "--out", str(out)], now=NOW, out=io.StringIO())
    with pytest.raises(tool.LicenceError, match="already exists"):
        tool.run(["--key", pem, *base, "--out", str(out)], now=NOW, out=io.StringIO())
    assert tool.run(["--key", pem, *base, "--out", str(out), "--force", "--tenants", "3"], now=NOW, out=io.StringIO()) == 0
    result = check_licence(licence_from_file(out.read_bytes(), out.name)[0], now=ms("2027-01-01T00:00:00"))
    assert result["valid"] and result["maxTenants"] == 3 and result["modules"] == ALL


def test_the_generator_inspect_refuses_a_tampered_file(tool, pem, tmp_path):
    out = tmp_path / "a.hawkai"
    tool.run(["--key", pem, "--installation-id", "HK-A", "--org", "Acme", "--users", "5", "--expires", "2027-12-31", "--out", str(out)], now=NOW, out=io.StringIO())
    body = json.loads(out.read_text())
    prefix, payload, signature = body["licence"].split(".")
    changed = json.loads(base64.urlsafe_b64decode(payload + "=="))
    changed["maxUsers"] = 5000
    body["licence"] = f"{prefix}.{b64url(json.dumps(changed).encode())}.{signature}"
    out.write_text(json.dumps(body))
    with pytest.raises(tool.LicenceError, match="not signed with the owner's key"):
        tool.run(["--inspect", str(out)], now=NOW, out=io.StringIO())
    assert tool.main(["--inspect", str(out)]) == 2


def test_the_generator_embeds_the_servers_issuer_key():
    text = TOOL.read_text()
    for issuer in activation_service.ISSUER_KEYS:
        assert issuer in text
