"""Downloads (app/api/routers/downloads.py, app/services/extension_downloads.py): the browser extension for everyone,
without signing in, set up for the address the browser used; the signed .crx, its update feed and the browser policy
when the release was signed. The extension release is a folder made here, as extension/scripts/package-release.mjs
makes it; the signing key is made for each run (no key is committed)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import plistlib
import xml.etree.ElementTree as ET
import zipfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.api.routers import downloads as downloads_router
from app.core.config import settings
from app.main import app
from app.services import activation_service
from app.services import ai_connector_catalogue, extension_catalogue
from app.services import extension_downloads as ext

VERSION = "0.1.9"
MANIFEST = {
    "manifest_version": 3,
    "name": "Hawk AI",
    "version": VERSION,
    "host_permissions": ["http://localhost/*", "https://localhost/*"],
    "storage": {"managed_schema": "managed_schema.json"},
}
PACKAGE = {
    "manifest.json": json.dumps(MANIFEST, indent=2).encode(),
    "managed_schema.json": b'{"type": "object", "properties": {}}\n',
    "options.html": b"<!doctype html><title>Hawk AI</title>\n",
    "dist/service-worker.js": b"console.log('service worker');\n",
    "rules/default_rules.json": b"[]\n",
}
GUPDATE = "{http://www.google.com/update2/response}"


@pytest.fixture()
def signing_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {"public_der": public_der, "pem": pem}


def make_release(root, *, key=None, extension_id=None):
    package = root / "package"
    for name, data in PACKAGE.items():
        (package / name).parent.mkdir(parents=True, exist_ok=True)
        (package / name).write_bytes(data)
    # Not in the release's file list: never shipped.
    (package / "stray-secret.pem").write_text("not to be shipped\n")
    release = {
        "name": "Hawk AI",
        "version": VERSION,
        "build_hash": "0123456789abcdef",
        "package_dir": "package",
        "files": sorted(PACKAGE),
        "signed": False,
        "extension_id": None,
        "public_key": None,
        "crx": None,
    }
    if key is not None:
        crx = b"Cr24" + b"\x03\x00\x00\x00" + b"fake crx body for the download test"
        (root / ext.CRX_FILE).write_bytes(crx)
        release.update(
            signed=True,
            extension_id=extension_id or ext.extension_id_of(key["public_der"]),
            public_key=base64.b64encode(key["public_der"]).decode(),
            crx={"file": ext.CRX_FILE, "size": len(crx), "sha256": hashlib.sha256(crx).hexdigest()},
        )
    (root / "release.json").write_text(json.dumps(release, indent=2))
    return root


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HAWK_EXTENSION_RELEASE_DIR", str(tmp_path / "extension-release"))
    monkeypatch.setenv("HTTP_REDIRECT_PORT", "3080")
    monkeypatch.setattr(ext, "https_state", lambda: ("http", False))
    downloads_router.limiter.reset()
    ext._load.cache_clear()
    ext._build_zip.cache_clear()
    (tmp_path / "extension-release").mkdir()
    yield tmp_path / "extension-release"
    downloads_router.limiter.reset()
    ext._load.cache_clear()
    ext._build_zip.cache_clear()


def client_for(base_url: str) -> TestClient:
    return TestClient(app, base_url=base_url, raise_server_exceptions=False)


PROXY = {"X-Forwarded-Prefix": "/api"}


def zip_contents(response) -> dict[str, bytes]:
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    assert archive.testzip() is None
    return {name: archive.read(name) for name in archive.namelist()}


def unpacked(response) -> tuple[dict, dict]:
    files = zip_contents(response)
    folder = f"hawk-ai-extension-{VERSION}/"
    assert all(name.startswith(folder) for name in files)
    return json.loads(files[folder + "manifest.json"]), json.loads(files[folder + "hawk-server.json"])


# ---- Open to everyone ------------------------------------------------------------------------------------------------


def test_every_download_answers_without_signing_in_and_sets_no_cookie(env, signing_key):
    make_release(env, key=signing_key)
    client = client_for("https://localhost:8333")
    for path in ("/downloads", "/downloads/browser-extension.zip", "/downloads/browser-extension.crx", "/downloads/extension-updates.xml", "/downloads/chrome-policy", "/downloads/extension-catalogue"):
        response = client.get(path, headers=PROXY)
        assert response.status_code == 200, (path, response.text)
        assert "set-cookie" not in response.headers, path


def test_the_downloads_stay_open_while_the_installation_is_deactivated(env, signing_key, monkeypatch):
    make_release(env, key=signing_key)
    monkeypatch.setattr(activation_service, "licence_active", lambda now=None: False)
    client = client_for("https://localhost:8333")
    # Signing in stays open after a licence ends (so owners can still read the POV report); without a session it is 401.
    assert client.get("/auth/me").status_code == 401
    assert client.get("/ai-systems").status_code == 503
    for path in ("/downloads", "/downloads/browser-extension.zip", "/downloads/browser-extension.crx", "/downloads/extension-updates.xml", "/downloads/chrome-policy", "/downloads/extension-catalogue"):
        assert client.get(path, headers=PROXY).status_code == 200, path


def test_an_untrusted_host_is_refused(env, signing_key):
    make_release(env, key=signing_key)
    response = client_for("https://evil.example").get("/downloads/browser-extension.zip", headers=PROXY)
    assert response.status_code == 400
    assert response.content.startswith(b"Invalid host header")


# ---- The list ---------------------------------------------------------------------------------------------------------


def test_without_a_release_the_list_says_so_and_the_files_are_404(env):
    client = client_for("http://localhost:3080")
    listing = client.get("/downloads", headers=PROXY)
    assert listing.status_code == 200
    extension = listing.json()["downloads"][0]
    assert extension["id"] == "browser-extension" and extension["available"] is False and extension["files"] == []
    assert extension["message"] == ext.MISSING_MESSAGE
    for path in ("/downloads/browser-extension.zip", "/downloads/browser-extension.crx", "/downloads/extension-updates.xml", "/downloads/chrome-policy"):
        response = client.get(path, headers=PROXY)
        assert response.status_code == 404, path
        assert response.json()["error"]


def test_an_unsigned_release_offers_the_zip_only(env):
    make_release(env)
    client = client_for("http://localhost:3080")
    extension = client.get("/downloads", headers=PROXY).json()["downloads"][0]
    assert extension["available"] is True and extension["signed"] is False and extension["extensionId"] is None
    assert extension["version"] == VERSION
    assert extension["browsers"] == ["Chrome", "Edge", "Brave"]
    assert [f["id"] for f in extension["files"]] == ["zip"]
    assert extension["files"][0]["url"] == "http://localhost:3080/api/downloads/browser-extension.zip"
    assert extension["files"][0]["path"] == "/downloads/browser-extension.zip"
    assert extension["files"][0]["size"] == len(client.get("/downloads/browser-extension.zip", headers=PROXY).content)
    assert extension["managedInstall"] is None
    assert extension["steps"]["unpacked"]
    for path in ("/downloads/browser-extension.crx", "/downloads/extension-updates.xml", "/downloads/chrome-policy"):
        response = client.get(path, headers=PROXY)
        assert response.status_code == 404, path
        assert response.json()["error"] == ext.UNSIGNED_MESSAGE
    manifest, _ = unpacked(client.get("/downloads/browser-extension.zip", headers=PROXY))
    assert "key" not in manifest


def test_a_signed_release_lists_the_crx_and_the_managed_install(env, signing_key):
    make_release(env, key=signing_key)
    extension = client_for("https://localhost:8333").get("/downloads", headers=PROXY).json()["downloads"][0]
    assert extension["signed"] is True
    assert extension["extensionId"] == ext.extension_id_of(signing_key["public_der"])
    crx = next(f for f in extension["files"] if f["id"] == "crx")
    assert crx["url"] == "https://localhost:8333/api/downloads/browser-extension.crx"
    assert crx["size"] == (env / ext.CRX_FILE).stat().st_size
    assert extension["managedInstall"]["url"] == "https://localhost:8333/api/downloads/chrome-policy"
    assert extension["managedInstall"]["updateUrl"] == "https://localhost:8333/api/downloads/extension-updates.xml"


def test_the_shipped_extension_may_call_this_server_across_origins(env, signing_key):
    # A managed install calls the server from chrome-extension://<id> with no host permission for the server's address
    # (its manifest lists localhost only), so the browser asks CORS. Before 0.3.45 only EXTENSION_CORS_ORIGINS was
    # allowed: every silent rollout to a real server address failed to enrol, sync its policy or send telemetry.
    client = client_for("https://localhost:8333")
    own = f"chrome-extension://{ext.extension_id_of(signing_key['public_der'])}"
    preflight = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"}

    # No signed release: nothing beyond the explicit list.
    make_release(env)
    assert ext.shipped_extension_origin() is None
    assert client.options("/extension/enroll", headers={"Origin": own, **preflight}).status_code == 400

    make_release(env, key=signing_key)
    assert ext.shipped_extension_origin() == own
    allowed = client.options("/extension/enroll", headers={"Origin": own, **preflight})
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == own
    catalogue = client.get("/downloads/extension-catalogue", headers={"Origin": own})
    assert catalogue.headers["access-control-allow-origin"] == own
    # Only this server's own extension: another extension, or a web page, is still refused.
    for origin in (f"chrome-extension://{'a' * 32}", "https://evil.example"):
        refused = client.options("/extension/enroll", headers={"Origin": origin, **preflight})
        assert refused.status_code == 400 and "access-control-allow-origin" not in refused.headers
        assert "access-control-allow-origin" not in client.get("/downloads/extension-catalogue", headers={"Origin": origin}).headers


def test_a_release_whose_id_does_not_match_its_key_is_not_offered_as_signed(env, signing_key):
    make_release(env, key=signing_key, extension_id="a" * 32)
    client = client_for("https://localhost:8333")
    extension = client.get("/downloads", headers=PROXY).json()["downloads"][0]
    assert extension["signed"] is False and extension["extensionId"] is None
    assert client.get("/downloads/browser-extension.crx", headers=PROXY).status_code == 404


# ---- The .zip, set up for the address used ---------------------------------------------------------------------------


def test_zip_over_plain_http(env):
    make_release(env)
    response = client_for("http://localhost:3080").get("/downloads/browser-extension.zip", headers=PROXY)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert response.headers["content-disposition"] == f'attachment; filename="hawk-ai-extension-{VERSION}.zip"'
    assert response.headers["cache-control"] == "no-store"
    files = zip_contents(response)
    folder = f"hawk-ai-extension-{VERSION}/"
    assert sorted(files) == sorted(folder + name for name in [*PACKAGE, "hawk-server.json"])
    for name in PACKAGE:
        if name != "manifest.json":
            assert files[folder + name] == PACKAGE[name]
    manifest, server = unpacked(response)
    assert server == {"backendUrl": "http://localhost:3080/api", "fallbackBackendUrls": []}
    assert "http://localhost:3080/*" in manifest["host_permissions"]
    assert manifest["host_permissions"][:2] == MANIFEST["host_permissions"]
    assert manifest["storage"] == MANIFEST["storage"]


def test_zip_over_https_with_a_self_signed_certificate_and_http_alongside(env, monkeypatch):
    make_release(env)
    monkeypatch.setattr(ext, "https_state", lambda: ("both", True))
    manifest, server = unpacked(client_for("https://localhost:8333").get("/downloads/browser-extension.zip", headers=PROXY))
    assert server == {"backendUrl": "https://localhost:8333/api", "fallbackBackendUrls": ["http://localhost:3080/api"]}
    assert "https://localhost:8333/*" in manifest["host_permissions"]
    assert "http://localhost:3080/*" in manifest["host_permissions"]


@pytest.mark.parametrize("state", [("https", True), ("both", False), ("http", False)])
def test_no_plain_http_fallback_unless_both_and_self_signed(env, monkeypatch, state):
    make_release(env)
    monkeypatch.setattr(ext, "https_state", lambda: state)
    _, server = unpacked(client_for("https://localhost:8333").get("/downloads/browser-extension.zip", headers=PROXY))
    assert server == {"backendUrl": "https://localhost:8333/api", "fallbackBackendUrls": []}


def test_zip_for_a_real_hostname_behind_the_front_proxy(env, monkeypatch):
    make_release(env)
    monkeypatch.setattr(settings, "trusted_hosts", "localhost,127.0.0.1,testserver,hawk.example.com")
    monkeypatch.setattr(ext, "https_state", lambda: ("https", False))
    client = client_for("https://localhost")
    manifest, server = unpacked(client.get("/downloads/browser-extension.zip", headers={**PROXY, "X-Forwarded-Host": "hawk.example.com"}))
    assert server == {"backendUrl": "https://hawk.example.com/api", "fallbackBackendUrls": []}
    assert "https://hawk.example.com/*" in manifest["host_permissions"]
    # An X-Forwarded-Host that is not a trusted host is not believed: the request's own (trusted) Host is used.
    _, server = unpacked(client.get("/downloads/browser-extension.zip", headers={**PROXY, "X-Forwarded-Host": "evil.example"}))
    assert server["backendUrl"] == "https://localhost/api"


def test_without_the_front_proxy_the_api_address_has_no_prefix(env, monkeypatch):
    make_release(env)
    monkeypatch.setattr(settings, "api_base_url", "")
    _, server = unpacked(client_for("http://127.0.0.1:8000").get("/downloads/browser-extension.zip"))
    assert server["backendUrl"] == "http://127.0.0.1:8000"


def test_the_signed_zip_carries_the_public_key_so_load_unpacked_gets_the_same_id(env, signing_key):
    make_release(env, key=signing_key)
    manifest, _ = unpacked(client_for("https://localhost:8333").get("/downloads/browser-extension.zip", headers=PROXY))
    assert base64.b64decode(manifest["key"]) == signing_key["public_der"]
    assert ext.extension_id_of(base64.b64decode(manifest["key"])) == ext.extension_id_of(signing_key["public_der"])


def test_files_outside_the_release_list_are_never_shipped(env, signing_key):
    make_release(env, key=signing_key)
    files = zip_contents(client_for("https://localhost:8333").get("/downloads/browser-extension.zip", headers=PROXY))
    assert not any(name.endswith(".pem") for name in files)


def test_the_extension_id_is_derived_as_chrome_derives_it():
    # The first 16 bytes of SHA-256 of the public key, each hex digit 0-f written a-p.
    digest = hashlib.sha256(b"key").hexdigest()[:32]
    assert ext.extension_id_of(b"key") == digest.translate(str.maketrans("0123456789abcdef", "abcdefghijklmnop"))


# ---- The .crx and the update feed ------------------------------------------------------------------------------------


def test_the_crx_is_served_as_is(env, signing_key):
    make_release(env, key=signing_key)
    response = client_for("https://localhost:8333").get("/downloads/browser-extension.crx", headers=PROXY)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/x-chrome-extension"
    assert response.content == (env / ext.CRX_FILE).read_bytes()


def test_the_update_feed_is_chromes_gupdate_xml(env, signing_key):
    make_release(env, key=signing_key)
    response = client_for("https://localhost:8333").get("/downloads/extension-updates.xml?x=id%3Dabc%26v%3D0.1.8", headers=PROXY)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/xml")
    root = ET.fromstring(response.content)
    assert root.tag == f"{GUPDATE}gupdate" and root.get("protocol") == "2.0"
    apps = root.findall(f"{GUPDATE}app")
    assert len(apps) == 1
    assert apps[0].get("appid") == ext.extension_id_of(signing_key["public_der"])
    check = apps[0].find(f"{GUPDATE}updatecheck")
    assert check.get("codebase") == "https://localhost:8333/api/downloads/browser-extension.crx"
    assert check.get("version") == VERSION
    assert check.get("hash_sha256") == hashlib.sha256((env / ext.CRX_FILE).read_bytes()).hexdigest()


# ---- The browser policy ----------------------------------------------------------------------------------------------


def test_the_chrome_policy_for_this_server(env, signing_key):
    make_release(env, key=signing_key)
    extension_id = ext.extension_id_of(signing_key["public_der"])
    response = client_for("https://localhost:8333").get("/downloads/chrome-policy", headers=PROXY)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    policy = response.json()
    update_url = "https://localhost:8333/api/downloads/extension-updates.xml"
    assert policy["extensionId"] == extension_id
    assert policy["updateUrl"] == update_url
    assert policy["extensionInstallForcelist"] == f"{extension_id};{update_url}"
    assert policy["extensionSettings"] == {
        extension_id: {
            "installation_mode": "force_installed",
            "update_url": update_url,
            "override_update_url": True,
            # The catalogue's AI sites, exempt from any runtime_blocked_hosts of the organisation's own.
            "runtime_allowed_hosts": extension_catalogue.catalogue_hosts(),
        }
    }
    assert "*://chatgpt.com" in policy["extensionSettings"][extension_id]["runtime_allowed_hosts"]
    # The keys extension/src/policy-sync.ts reads from chrome.storage.managed.
    assert policy["managedStorage"] == {
        "api_base_url": "https://localhost:8333/api",
        "enterprise_managed": True,
        "policy_locked": True,
        "block_ai_sites_when_unprotected": False,
    }

    snippets = policy["snippets"]
    reg = snippets["windowsReg"]
    assert set(reg) == {"chrome", "edge", "brave"}
    assert reg["chrome"].startswith("Windows Registry Editor Version 5.00\r\n")
    assert "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist]" in reg["chrome"]
    assert f'"1"="{extension_id};{update_url}"' in reg["chrome"]
    assert f"[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome\\3rdparty\\extensions\\{extension_id}\\policy]" in reg["chrome"]
    assert '"api_base_url"="https://localhost:8333/api"' in reg["chrome"]
    assert '"policy_locked"=dword:00000001' in reg["chrome"]
    assert '"block_ai_sites_when_unprotected"=dword:00000000' in reg["chrome"]
    settings_line = next(line for line in reg["chrome"].split("\r\n") if line.startswith('"ExtensionSettings"='))
    settings_json = settings_line.split("=", 1)[1][1:-1].replace('\\"', '"').replace("\\\\", "\\")
    assert json.loads(settings_json) == policy["extensionSettings"]
    assert "Policies\\Microsoft\\Edge" in reg["edge"] and "Policies\\BraveSoftware\\Brave" in reg["brave"]

    profile = plistlib.loads(snippets["macosMobileconfig"].encode())
    assert profile["PayloadType"] == "Configuration"
    by_type = {payload["PayloadType"]: payload for payload in profile["PayloadContent"]}
    assert by_type["com.google.Chrome"]["ExtensionInstallForcelist"] == [f"{extension_id};{update_url}"]
    assert by_type["com.google.Chrome"]["ExtensionSettings"] == policy["extensionSettings"]
    assert by_type[f"com.google.Chrome.extensions.{extension_id}"]["api_base_url"] == "https://localhost:8333/api"
    assert by_type[f"com.google.Chrome.extensions.{extension_id}"]["policy_locked"] is True
    assert "com.microsoft.Edge" in by_type and "com.brave.Browser" in by_type
    assert len({payload["PayloadUUID"] for payload in profile["PayloadContent"]}) == len(profile["PayloadContent"])

    assert f"ExtensionInstallForcelist -array '{extension_id};{update_url}'" in snippets["macosDefaults"]
    assert "<key>runtime_allowed_hosts</key><array><string>*://chatgpt.com</string>" in snippets["macosDefaults"]
    assert f"com.google.Chrome.extensions.{extension_id}' api_base_url -string 'https://localhost:8333/api'" in snippets["macosDefaults"]

    linux = json.loads(snippets["linuxJson"])
    assert linux["ExtensionInstallForcelist"] == [f"{extension_id};{update_url}"]
    assert linux["3rdparty"]["extensions"][extension_id] == policy["managedStorage"]

    admin = snippets["googleAdmin"]
    assert any(extension_id in step and update_url in step for step in admin["steps"])
    assert admin["policyForExtensions"] == {
        "api_base_url": {"Value": "https://localhost:8333/api"},
        "enterprise_managed": {"Value": True},
        "policy_locked": {"Value": True},
        "block_ai_sites_when_unprotected": {"Value": False},
    }


def test_the_extension_catalogue_is_public_data(env):
    # No release needed: the catalogue is data the extension reads before anyone signs in.
    response = client_for("http://localhost:3080").get("/downloads/extension-catalogue", headers=PROXY)
    assert response.status_code == 200 and "set-cookie" not in response.headers
    body = response.json()
    assert body == {**extension_catalogue.catalogue_payload(), **ai_connector_catalogue.catalogue_payload()}
    assert sorted(body) == [
        "connector_catalogue", "connector_catalogue_version",
        "detection_patterns", "detection_patterns_version", "site_profiles", "site_profiles_disabled", "site_profiles_version",
    ]


def test_the_policy_notes_the_self_signed_certificate(env, signing_key, monkeypatch):
    make_release(env, key=signing_key)
    monkeypatch.setattr(ext, "https_state", lambda: ("both", True))
    notes = client_for("https://localhost:8333").get("/downloads/chrome-policy", headers=PROXY).json()["notes"]
    assert any("self-signed" in note and "http://localhost:3080" in note for note in notes)


def test_no_answer_carries_a_secret(env, signing_key, monkeypatch):
    make_release(env, key=signing_key)
    monkeypatch.setattr(ext, "https_state", lambda: ("both", True))
    client = client_for("https://localhost:8333")
    private_lines = [line for line in signing_key["pem"].strip().splitlines()[1:-1] if len(line) >= 32]
    secrets = [*private_lines, str(settings.secret_key), str(settings.connector_secrets_key), str(settings.onprem_bundle_signing_secret)]
    for path in ("/downloads", "/downloads/browser-extension.zip", "/downloads/browser-extension.crx", "/downloads/extension-updates.xml", "/downloads/chrome-policy", "/downloads/extension-catalogue"):
        response = client.get(path, headers=PROXY)
        bodies = [response.content]
        if path.endswith(".zip"):
            bodies += list(zip_contents(response).values())
        else:
            # The extension's own scripts name "PRIVATE KEY" (its detectors look for keys); nothing else may.
            assert b"PRIVATE KEY" not in response.content, path
        for body in bodies:
            for secret in secrets:
                assert secret.encode() not in body, path


def test_each_address_may_ask_so_many_times_a_minute(env, monkeypatch):
    make_release(env)
    monkeypatch.setattr(downloads_router, "LIMIT_PER_MINUTE", 3)
    client = client_for("http://localhost:3080")
    assert [client.get("/downloads", headers=PROXY).status_code for _ in range(4)] == [200, 200, 200, 429]
    refused = client.get("/downloads", headers=PROXY)
    assert refused.status_code == 429 and int(refused.headers["retry-after"]) >= 1
