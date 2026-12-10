"""The extension's catalogue as data (app/services/extension_catalogue.py): the defaults here and the extension's
built-in copy stay the same, every default passes the checks the extension applies, the server's copy is signed and a
changed one is not served, and the extension's status report says which catalogue version it uses. Administrators'
sites over the defaults: tests/test_extension_ai_sites.py."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///:memory:")

from app.db.session import Base, get_db
from app.main import app
from app.services import extension_catalogue as catalogue

EXTENSION_CATALOGUE_DIR = Path(__file__).resolve().parents[3] / "extension" / "src" / "catalogue"
SITES_JSON = EXTENSION_CATALOGUE_DIR / "site-profiles.default.json"
PATTERNS_JSON = EXTENSION_CATALOGUE_DIR / "detection-patterns.default.json"

needs_extension_sources = pytest.mark.skipif(
    not SITES_JSON.exists(), reason="the extension sources are not next to the API (an API-only image)"
)


# ---- The defaults are the extension's built-in copy -------------------------------------------------------------------


@needs_extension_sources
def test_site_profiles_match_the_extension_built_in_copy() -> None:
    shipped = json.loads(SITES_JSON.read_text(encoding="utf-8"))
    assert shipped["version"] == catalogue.SITE_PROFILES_VERSION
    assert shipped["profiles"] == catalogue.SITE_PROFILES


@needs_extension_sources
def test_detection_patterns_match_the_extension_built_in_copy() -> None:
    shipped = json.loads(PATTERNS_JSON.read_text(encoding="utf-8"))
    assert shipped.pop("version") == catalogue.DETECTION_PATTERNS_VERSION
    assert shipped == catalogue.DETECTION_PATTERNS


def test_spelled_number_words_are_the_server_detector_s_own() -> None:
    from app.services.detection import spelled_numbers

    words = catalogue.DETECTION_PATTERNS["spelled_numbers"]
    assert words["digit_words"] == spelled_numbers.DIGIT_WORDS
    assert words["multipliers"] == spelled_numbers.MULTIPLIERS
    assert tuple(words["ssn_context_words"]) == spelled_numbers.SSN_CONTEXT_WORDS


# ---- The shape the extension accepts ------------------------------------------------------------------------------------


def test_every_default_profile_passes_the_extension_checks() -> None:
    ids = [profile["app_id"] for profile in catalogue.SITE_PROFILES]
    assert len(ids) == len(set(ids)) and ids[-1] == catalogue.GENERIC_APP_ID
    for profile in catalogue.SITE_PROFILES:
        assert catalogue.site_profile_problems(profile) == [], profile["app_id"]
    for key in ("prompt_injection_patterns", "prompt_decomposition_patterns"):
        assert catalogue.pattern_list_problems(catalogue.DETECTION_PATTERNS[key]) == [], key


def test_the_checks_refuse_what_the_extension_refuses() -> None:
    good = dict(catalogue.SITE_PROFILES[0])
    assert catalogue.site_profile_problems({**good, "app_id": "Bad Id"}) == ["app_id"]
    assert catalogue.site_profile_problems({**good, "host_patterns": ["http://chatgpt.com/*"]}) == ["host_patterns"]
    assert catalogue.site_profile_problems({**good, "host_patterns": ["https://*/*"]}) == ["host_patterns"]
    assert catalogue.site_profile_problems({**good, "host_patterns": []}) == ["host_patterns"]
    assert catalogue.site_profile_problems({**good, "submit_selectors": ["a { color: red }"]}) == ["submit_selectors"]
    assert catalogue.site_profile_problems({**good, "upload_selectors": [f"#u{i}" for i in range(21)]}) == ["upload_selectors"]
    assert catalogue.site_profile_problems({**good, "risk_level": "extreme"}) == ["risk_level"]
    assert catalogue.pattern_list_problems([]) == ["list"]
    assert catalogue.pattern_list_problems([{"id": "x", "pattern": "a" * 513}]) == ["x: pattern"]
    assert catalogue.pattern_list_problems([{"id": "x", "pattern": "a", "flags": "g"}]) == ["x: flags"]


def test_catalogue_payload_and_hosts() -> None:
    payload = catalogue.catalogue_payload()
    assert payload["site_profiles_version"] == catalogue.SITE_PROFILES_VERSION
    assert payload["detection_patterns_version"] == catalogue.DETECTION_PATTERNS_VERSION
    # A copy: changing the answer never changes the defaults.
    payload["site_profiles"][0]["name"] = "changed"
    assert catalogue.SITE_PROFILES[0]["name"] == "ChatGPT"
    hosts = catalogue.catalogue_hosts()
    assert "*://chatgpt.com" in hosts and "*://www.perplexity.ai" in hosts
    assert all(host.startswith("*://") and "/" not in host.removeprefix("*://") for host in hosts)


# ---- The built-in catalogue is a signed file shipped with the server ------------------------------------------------------


def test_the_shipped_catalogue_is_signed_and_is_the_extension_copy() -> None:
    assert catalogue.builtin_catalogue().status == "verified"
    shipped = json.loads(catalogue.CATALOGUE_FILE.read_text(encoding="utf-8"))
    assert shipped["profiles"] == catalogue.SITE_PROFILES
    if SITES_JSON.exists():
        assert json.loads(SITES_JSON.read_text(encoding="utf-8")) == shipped


def _copy_catalogue(tmp_path: Path) -> tuple[Path, Path]:
    doc = tmp_path / "site_profiles.json"
    sig = tmp_path / "site_profiles.sig.json"
    doc.write_text(catalogue.CATALOGUE_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    sig.write_text(catalogue.CATALOGUE_SIGNATURE_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    return doc, sig


def test_a_changed_catalogue_file_is_not_served(tmp_path, caplog) -> None:
    doc, sig = _copy_catalogue(tmp_path)
    assert catalogue.load_builtin_catalogue(doc, sig).status == "verified"
    data = json.loads(doc.read_text(encoding="utf-8"))
    data["profiles"][0]["host_patterns"].append("https://evil.example.com/*")
    doc.write_text(json.dumps(data), encoding="utf-8")
    loaded = catalogue.load_builtin_catalogue(doc, sig)
    assert loaded.profiles == [] and "does not match" in loaded.status


def test_a_signature_by_an_unknown_key_or_a_missing_one_is_refused(tmp_path) -> None:
    doc, sig = _copy_catalogue(tmp_path)
    envelope = json.loads(sig.read_text(encoding="utf-8"))
    with pytest.raises(catalogue.CatalogueSignatureError):
        catalogue.verify_catalogue(json.loads(doc.read_text(encoding="utf-8")), envelope, keys={})
    bad = dict(envelope, signature=envelope["signature"][:-4] + "AAAA")
    with pytest.raises(catalogue.CatalogueSignatureError):
        catalogue.verify_catalogue(json.loads(doc.read_text(encoding="utf-8")), bad)
    sig.unlink()
    assert catalogue.load_builtin_catalogue(doc, sig).profiles == []


def test_host_patterns_take_a_path_prefix_and_hosts_drop_it() -> None:
    for good in ("https://huggingface.co/chat*", "https://console.groq.com/playground*", "https://a.example.com/x/y/*"):
        assert catalogue.is_valid_host_pattern(good), good
    for bad in ("https://huggingface.co/chat", "https://huggingface.co//chat*", "https://huggingface.co/chat*\n", "https://*.com/*"):
        assert not catalogue.is_valid_host_pattern(bad), bad
    assert catalogue.runtime_host("https://huggingface.co/chat*") == "*://huggingface.co"
    hosts = catalogue.catalogue_hosts()
    for host in ("*://chat.deepseek.com", "*://chat.mistral.ai", "*://www.meta.ai", "*://huggingface.co", "*://www.bing.com", "*://kimi.moonshot.cn"):
        assert host in hosts


# ---- The status report names the catalogue in use -------------------------------------------------------------------


@pytest.fixture()
def test_env(tmp_path):
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'catalogue.sqlite3'}", connect_args={"check_same_thread": False})
    session_local = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        yield client
    finally:
        client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def test_the_status_report_shows_the_catalogue_version_in_use(test_env) -> None:
    client = test_env
    registered = client.post("/auth/register", json={"email": "catalogue@example.com", "password": "Password123!", "full_name": "Owner"})
    assert registered.status_code == 200, registered.text
    body = registered.json()
    headers = {"Authorization": f"Bearer {body['access_token']}", "X-Tenant-ID": body["tenants"][0]["id"]}

    policy = client.get("/extension/policy-sync", headers=headers).json()
    assert policy["site_profiles_version"] == catalogue.SITE_PROFILES_VERSION
    assert policy["site_profiles"] == catalogue.SITE_PROFILES
    assert policy["site_profiles_disabled"] == []
    assert policy["detection_patterns"] == catalogue.DETECTION_PATTERNS

    response = client.post(
        "/extension/status",
        headers=headers,
        json={
            "extension_id": "hawk-ext",
            "extension_version": "0.1.10",
            "browser": "chrome",
            "endpoint_id": "endpoint-1",
            "hostname": "laptop-1",
            "healthy": True,
            "status": "ok",
            "last_sync_at": datetime.now(timezone.utc).isoformat(),
            "platform_mode": "enforce",
            "site_profiles_version": "2026.12.1",
            "site_profiles_source": "server",
            "detection_patterns_version": "2026.12.1",
            "dynamic_sites_registered": 2,
            "dynamic_sites_missing_permission": 1,
            "backend_url_source": "package",
        },
    )
    assert response.status_code == 200, response.text
    instance = client.get("/extension/health", headers=headers).json()["instances"][0]
    assert instance["site_profiles_version"] == "2026.12.1"
    assert instance["site_profiles_source"] == "server"
    assert instance["detection_patterns_version"] == "2026.12.1"
    assert instance["dynamic_sites_registered"] == 2
    assert instance["dynamic_sites_missing_permission"] == 1
