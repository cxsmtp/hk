"""The browser extension, offered for download by this server (app/api/routers/downloads.py; the sign-in page's
Downloads, apps/web/src/app/downloads/page.tsx).

What the image ships (infra/Dockerfile.api, stage ``extension``; extension/scripts/package-release.mjs), in
HAWK_EXTENSION_RELEASE_DIR (default /workspace/extension-release):

- ``release.json``: the version and build hash, and when the release workflow signed it, the extension ID, its public key
  and the .crx's size and SHA-256 (nothing secret: the private key is a GitHub Actions secret, EXTENSION_SIGNING_KEY,
  only ever mounted into the build step that signs);
- ``package/``: the unpacked extension (manifest, pages, rules, the minified bundles, the managed-storage schema);
- ``hawk-ai-extension.crx``: the CRX3 package signed with that key, when there was one.

One .crx serves every customer, so it carries no update_url of its own. Each server gives its own address in what it
hands out: the .zip for "Load unpacked" gets a ``hawk-server.json`` and host permissions for this server, and the
browser policy for a managed install (ExtensionSettings with ``update_url`` and ``override_update_url``, and the
ExtensionInstallForcelist entry ``<id>;<update URL>``) points the browser at this server's update feed.

The address is the one the browser used, taken from a request the API's trusted-hosts check let through
(TRUSTED_HOSTS): its Host, or X-Forwarded-Host when that names a trusted host too, the scheme uvicorn read from
X-Forwarded-Proto (--proxy-headers), and the prefix the front proxy says it strips (X-Forwarded-Prefix, /api).
"""

from __future__ import annotations

import base64
import functools
import hashlib
import io
import json
import os
import re
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from fastapi import Request

from app.core.config import settings
from app.core.session_cookies import _api_prefix
from app.services import extension_catalogue

CRX_FILE = "hawk-ai-extension.crx"
SERVER_FILE = "hawk-server.json"
DOWNLOADS_PATH = "/downloads"
ZIP_PATH = "/downloads/browser-extension.zip"
CRX_PATH = "/downloads/browser-extension.crx"
UPDATES_PATH = "/downloads/extension-updates.xml"
POLICY_PATH = "/downloads/chrome-policy"
CATALOGUE_PATH = "/downloads/extension-catalogue"
MAX_PACKAGE_FILES = 500
MAX_PACKAGE_BYTES = 32 * 1024 * 1024
_EXTENSION_ID = re.compile(r"^[a-p]{32}$")
_VERSION = re.compile(r"^\d+(\.\d+){0,3}$")
_HOSTNAME = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_IPV6 = re.compile(r"^\[[0-9A-Fa-f:.]+\]$")
_FIXED_DATE = (1980, 1, 1, 0, 0, 0)

UNSIGNED_MESSAGE = (
    "This server's browser extension is not signed (the release that built it had no signing key), so there is no "
    ".crx, update feed or managed install: download the .zip for Load unpacked instead."
)
MISSING_MESSAGE = "This server has no browser extension package (it was built without one)."


class DownloadUnavailable(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class Release:
    root: Path
    version: str
    build_hash: str
    files: tuple[str, ...]
    extension_id: str | None
    public_key: str | None
    crx_size: int | None
    crx_sha256: str | None

    @property
    def signed(self) -> bool:
        return bool(self.extension_id and self.crx_size)

    @property
    def package_dir(self) -> Path:
        return self.root / "package"

    @property
    def crx_file(self) -> Path:
        return self.root / CRX_FILE


def release_dir() -> Path:
    return Path(str(os.environ.get("HAWK_EXTENSION_RELEASE_DIR") or settings.hawk_extension_release_dir))


def _stamp(root: Path) -> str:
    parts = []
    for name in ("release.json", CRX_FILE):
        try:
            stat = (root / name).stat()
            parts.append(f"{stat.st_mtime_ns}:{stat.st_size}")
        except OSError:
            parts.append("-")
    return "|".join(parts)


def load_release() -> Release | None:
    """The extension the image ships, or None when it has none (a build without the extension stage, tests)."""

    root = release_dir()
    return _load(str(root), _stamp(root))


@functools.lru_cache(maxsize=4)
def _load(root_text: str, stamp: str) -> Release | None:
    del stamp  # the cache key: a new release.json or .crx is read again
    root = Path(root_text)
    try:
        raw = json.loads((root / "release.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    version = str(raw.get("version") or "")
    if not _VERSION.match(version):
        return None
    files = tuple(sorted(str(name) for name in raw.get("files") or [] if _safe_name(str(name))))
    extension_id = str(raw.get("extension_id") or "") or None
    public_key = str(raw.get("public_key") or "") or None
    crx = raw.get("crx") if isinstance(raw.get("crx"), dict) else None
    crx_size: int | None = None
    crx_sha256: str | None = None
    if raw.get("signed") and extension_id and public_key and crx and (root / CRX_FILE).is_file():
        try:
            key_der = base64.b64decode(public_key, validate=True)
        except ValueError:
            key_der = b""
        # The ID is the key's (the first 16 bytes of its SHA-256, 0-f as a-p): a release.json that disagrees is not used.
        if _EXTENSION_ID.match(extension_id) and extension_id_of(key_der) == extension_id:
            crx_size = (root / CRX_FILE).stat().st_size
            crx_sha256 = str(crx.get("sha256") or "") or None
    if not crx_size:
        extension_id = public_key = None
    return Release(
        root=root,
        version=version,
        build_hash=str(raw.get("build_hash") or ""),
        files=files,
        extension_id=extension_id,
        public_key=public_key,
        crx_size=crx_size,
        crx_sha256=crx_sha256,
    )


def shipped_extension_origin() -> str | None:
    """The extension this server ships, as a CORS origin: chrome-extension://<the signed release's ID> (Edge and Brave
    use the same scheme and ID), or None when the release is not signed.

    A managed install (the silent rollout scripts, GET /downloads/chrome-policy) calls this server from that origin to
    enrol, sync its policy and send telemetry. Its manifest has host permissions for localhost only, so for any other
    server address the browser asks CORS (app/main.py ExtensionAwareCORSMiddleware). Only this server's own extension:
    EXTENSION_CORS_ORIGINS still adds others."""

    try:
        release = load_release()
    except Exception:  # noqa: BLE001 - CORS never fails a request on the release folder
        return None
    if release is None or not release.signed or not release.extension_id:
        return None
    return f"chrome-extension://{release.extension_id}"


def extension_id_of(public_key_der: bytes) -> str:
    digest = hashlib.sha256(public_key_der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(digit, 16)) for digit in digest)


def _safe_name(name: str) -> bool:
    parts = name.split("/")
    return bool(name) and not name.startswith("/") and "\\" not in name and all(p not in ("", ".", "..") for p in parts)


# ---- Where this server is, as the browser reached it ------------------------------------------------------------------


@dataclass(frozen=True)
class Origin:
    scheme: str
    host: str  # hostname or [ipv6], lower case
    port: int | None
    prefix: str  # the API's path on the origin, e.g. /api, or ""

    @property
    def origin(self) -> str:
        default = 443 if self.scheme == "https" else 80
        return f"{self.scheme}://{self.host}{'' if self.port in (None, default) else f':{self.port}'}"

    @property
    def api(self) -> str:
        return f"{self.origin}{self.prefix}"

    def url(self, path: str) -> str:
        return f"{self.api}{path}"


def _trusted_patterns() -> list[str]:
    return [host.strip() for host in str(settings.trusted_hosts or "").split(",") if host.strip()]


def host_trusted(hostname: str) -> bool:
    """TRUSTED_HOSTS, matched as the API's TrustedHostMiddleware matches it (``*``, ``*.example.com``, exact names)."""

    for pattern in _trusted_patterns():
        if pattern == "*" or hostname == pattern or (pattern.startswith("*") and hostname.endswith(pattern[1:])):
            return True
    return False


def _split_host(value: str) -> tuple[str, int | None] | None:
    text = str(value or "").strip()
    if not text or len(text) > 300:
        return None
    match = re.match(r"^(\[[^\]]+\]|[^:]+)(?::(\d{1,5}))?$", text)
    if not match:
        return None
    host, port_text = match.group(1).lower(), match.group(2)
    if not (_HOSTNAME.match(host) or _IPV6.match(host)) or len(host) > 253:
        return None
    port = int(port_text) if port_text else None
    if port is not None and not 0 < port < 65536:
        return None
    return host, port


def request_origin(request: Request) -> Origin:
    """This server as the browser reached it. Raises DownloadUnavailable(400) when the address cannot be used."""

    scheme = request.url.scheme if request.url.scheme in ("http", "https") else "http"
    candidates = []
    forwarded = str(request.headers.get("x-forwarded-host") or "").split(",")[0].strip()
    if forwarded:
        candidates.append(forwarded)
    candidates.append(str(request.headers.get("host") or ""))
    for candidate in candidates:
        parts = _split_host(candidate)
        # The trusted-hosts check compares the name without the port, as the middleware does.
        if parts and host_trusted(parts[0]):
            host, port = parts
            return Origin(scheme=scheme, host=host, port=port, prefix=_api_prefix(request))
    raise DownloadUnavailable(400, "This server's address could not be read from the request (Host is not a trusted host).")


def https_state() -> tuple[str, bool]:
    """Settings → HTTPS: the mode (http, both, https) and whether the certificate in use is self-signed."""

    try:
        from app.services import https_runtime

        manager = https_runtime.manager()
        return str(manager.mode), bool(manager.self_signed)
    except Exception:  # noqa: BLE001 - the downloads never fail on the HTTPS state; no fallback is offered then
        return "", False


def _port_env(name: str, default: int) -> int:
    try:
        value = int(str(os.environ.get(name) or default).strip())
    except ValueError:
        return default
    return value if 0 < value < 65536 else default


def plain_http_fallback(origin: Origin) -> Origin | None:
    """The plain-http address next to HTTPS ('both'), for an extension that meets a self-signed certificate its
    browser does not trust yet (the front proxy serves plain http on HTTP_REDIRECT_PORT then, app/services/https_proxy.py)."""

    if origin.scheme != "https":
        return None
    mode, self_signed = https_state()
    if mode != "both" or not self_signed:
        return None
    return Origin(scheme="http", host=origin.host, port=_port_env("HTTP_REDIRECT_PORT", 80), prefix=origin.prefix)


def fallback_api_urls(origin: Origin) -> list[str]:
    plain = plain_http_fallback(origin)
    return [plain.api] if plain else []


def _permission(origin_url: str) -> str:
    return f"{origin_url}/*"


# ---- The .zip for Load unpacked ---------------------------------------------------------------------------------------


def server_config(origin: Origin) -> dict[str, Any]:
    return {"backendUrl": origin.api, "fallbackBackendUrls": fallback_api_urls(origin)}


def zip_name(release: Release) -> str:
    return f"hawk-ai-extension-{release.version}.zip"


def build_zip(release: Release, origin: Origin) -> bytes:
    config = server_config(origin)
    return _build_zip(str(release.root), _stamp(release.root), json.dumps(config, sort_keys=True))


@functools.lru_cache(maxsize=16)
def _build_zip(root_text: str, stamp: str, config_text: str) -> bytes:
    del stamp
    release = _load(root_text, _stamp(Path(root_text)))
    if release is None:
        raise DownloadUnavailable(404, MISSING_MESSAGE)
    config = json.loads(config_text)
    package = release.package_dir.resolve()
    folder = f"hawk-ai-extension-{release.version}"
    contents: dict[str, bytes] = {}
    total = 0
    for name in release.files[:MAX_PACKAGE_FILES]:
        path = (package / name).resolve()
        if package not in path.parents or not path.is_file() or path.is_symlink():
            continue
        data = path.read_bytes()
        total += len(data)
        if total > MAX_PACKAGE_BYTES:
            raise DownloadUnavailable(500, "The extension package is larger than expected.")
        contents[name] = data
    if "manifest.json" not in contents:
        raise DownloadUnavailable(404, MISSING_MESSAGE)
    manifest = json.loads(contents["manifest.json"])
    permissions = list(manifest.get("host_permissions") or [])
    for url in [config["backendUrl"], *config["fallbackBackendUrls"]]:
        scheme, rest = url.split("://", 1)
        wanted = _permission(f"{scheme}://{rest.split('/', 1)[0]}")
        if wanted not in permissions:
            permissions.append(wanted)
    manifest["host_permissions"] = permissions
    if release.public_key:
        # The signed package's key: Load unpacked then gives the extension the same ID as the managed install.
        manifest["key"] = release.public_key
    contents["manifest.json"] = (json.dumps(manifest, indent=2) + "\n").encode()
    contents[SERVER_FILE] = (json.dumps(config, indent=2) + "\n").encode()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name in sorted(contents):
            info = zipfile.ZipInfo(f"{folder}/{name}", date_time=_FIXED_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, contents[name])
    return buffer.getvalue()


# ---- The update feed and the browser policy ---------------------------------------------------------------------------


def update_xml(release: Release, origin: Origin) -> str:
    """Chrome's update manifest (gupdate): this server's .crx and its version."""

    attributes = f"codebase={quoteattr(origin.url(CRX_PATH))} version={quoteattr(release.version)}"
    if release.crx_sha256:
        attributes += f" hash_sha256={quoteattr(release.crx_sha256)}"
    return (
        "<?xml version='1.0' encoding='UTF-8'?>\n"
        "<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n"
        f"  <app appid={quoteattr(str(release.extension_id))}>\n"
        f"    <updatecheck {attributes} />\n"
        "  </app>\n"
        "</gupdate>\n"
    )


BROWSERS = {
    "chrome": {
        "name": "Google Chrome",
        "registry": r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome",
        "macos": "com.google.Chrome",
        "linux": "/etc/opt/chrome/policies/managed/hawk-ai.json",
    },
    "edge": {
        "name": "Microsoft Edge",
        "registry": r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge",
        "macos": "com.microsoft.Edge",
        "linux": "/etc/opt/edge/policies/managed/hawk-ai.json",
    },
    "brave": {
        "name": "Brave",
        "registry": r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\BraveSoftware\Brave",
        "macos": "com.brave.Browser",
        "linux": "/etc/brave/policies/managed/hawk-ai.json",
    },
}


def managed_storage(origin: Origin) -> dict[str, Any]:
    """The extension's own policy (chrome.storage.managed, the "3rdparty" policy), with the keys
    extension/src/policy-sync.ts reads: api_base_url (also read as backendUrl), enterprise_managed, policy_locked, and
    block_ai_sites_when_unprotected (written as false: set it to true to block AI sites until protection is active)."""

    return {
        "api_base_url": origin.api,
        "enterprise_managed": True,
        "policy_locked": True,
        "block_ai_sites_when_unprotected": False,
    }


def _reg_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def windows_reg(extension_id: str, update_url: str, storage: dict[str, Any], browser: str) -> str:
    base = BROWSERS[browser]["registry"]
    settings_json = json.dumps(extension_settings(extension_id, update_url), separators=(",", ":"))
    lines = [
        "Windows Registry Editor Version 5.00",
        "",
        f"; Hawk AI browser extension for {BROWSERS[browser]['name']}: installed and kept up to date from this server.",
        "; The value name \"1\" below is the entry's number in ExtensionInstallForcelist: use a free number if 1 is taken.",
        f"[{base}\\ExtensionInstallForcelist]",
        f"\"1\"={_reg_string(f'{extension_id};{update_url}')}",
        "",
        "; ExtensionSettings makes the browser keep checking this server for updates (override_update_url).",
        "; It replaces an ExtensionSettings value you already have: if you use one, add this extension's entry to it instead.",
        f"[{base}]",
        f"\"ExtensionSettings\"={_reg_string(settings_json)}",
        "",
        "; The extension's own settings (chrome.storage.managed): which Hawk AI server it uses, locked.",
        f"[{base}\\3rdparty\\extensions\\{extension_id}\\policy]",
    ]
    for key, value in storage.items():
        if isinstance(value, bool):
            lines.append(f"\"{key}\"=dword:{1 if value else 0:08x}")
        else:
            lines.append(f"\"{key}\"={_reg_string(str(value))}")
    return "\r\n".join(lines) + "\r\n"


def extension_settings(extension_id: str, update_url: str) -> dict[str, Any]:
    """The extension's ExtensionSettings entry: force-installed from this server, and runtime_allowed_hosts with the AI
    sites of the catalogue (app/services/extension_catalogue.py). An organisation that keeps extensions off some sites
    with runtime_blocked_hosts would otherwise keep Hawk AI off an AI site that falls under it; runtime_allowed_hosts
    exempts these hosts for this extension only. It grants nothing by itself: the extension still runs on an AI site
    added after its release only once its optional host permission is granted (the Options page button "Allow Hawk AI
    on new AI sites"; extension/src/dynamic-sites.ts)."""

    return {
        extension_id: {
            "installation_mode": "force_installed",
            "update_url": update_url,
            "override_update_url": True,
            "runtime_allowed_hosts": extension_catalogue.catalogue_hosts(),
        }
    }


def public_catalogue(db: Any = None) -> dict[str, Any]:
    """GET /downloads/extension-catalogue: the extension's site profiles and detection patterns (the defaults and the
    server-wide AI sites of Deployments → AI sites, nothing of one workspace), for a browser that knows this server's address (managed policy, downloaded package) but has
    nobody signed in yet. Signed in, the extension gets the same keys in its policy sync."""

    from app.services import ai_connector_catalogue

    # With the AI connector catalogue (how a consent to connect a data source to an AI app is recognised).
    return {**extension_catalogue.catalogue_payload(db), **ai_connector_catalogue.catalogue_payload()}


def _plist_value(value: Any, indent: str) -> list[str]:
    if isinstance(value, bool):
        return [f"{indent}<{'true' if value else 'false'}/>"]
    if isinstance(value, dict):
        out = [f"{indent}<dict>"]
        for key, inner in value.items():
            out.append(f"{indent}\t<key>{escape(str(key))}</key>")
            out.extend(_plist_value(inner, indent + "\t"))
        out.append(f"{indent}</dict>")
        return out
    if isinstance(value, list):
        out = [f"{indent}<array>"]
        for inner in value:
            out.extend(_plist_value(inner, indent + "\t"))
        out.append(f"{indent}</array>")
        return out
    if isinstance(value, int):
        return [f"{indent}<integer>{value}</integer>"]
    return [f"{indent}<string>{escape(str(value))}</string>"]


def mobileconfig(extension_id: str, update_url: str, storage: dict[str, Any], origin: Origin) -> str:
    """A macOS configuration profile (for an MDM, or to open on a test Mac) for Chrome, Edge and Brave: the forced
    install from this server, and the extension's own settings (the <browser>.extensions.<id> domain)."""

    seed = f"hawk-ai-extension|{extension_id}|{origin.api}"

    def payload_uuid(name: str) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{seed}|{name}")).upper()

    payloads = []
    for key, browser in BROWSERS.items():
        payloads.append({
            "PayloadType": browser["macos"],
            "PayloadIdentifier": f"ai.hawk.extension.{key}",
            "PayloadUUID": payload_uuid(key),
            "PayloadVersion": 1,
            "PayloadDisplayName": f"Hawk AI extension for {browser['name']}",
            "ExtensionInstallForcelist": [f"{extension_id};{update_url}"],
            "ExtensionSettings": extension_settings(extension_id, update_url),
        })
        payloads.append({
            "PayloadType": f"{browser['macos']}.extensions.{extension_id}",
            "PayloadIdentifier": f"ai.hawk.extension.{key}.settings",
            "PayloadUUID": payload_uuid(f"{key}-settings"),
            "PayloadVersion": 1,
            "PayloadDisplayName": f"Hawk AI extension settings for {browser['name']}",
            **storage,
        })
    profile = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": "ai.hawk.extension",
        "PayloadUUID": payload_uuid("profile"),
        "PayloadDisplayName": "Hawk AI browser extension",
        "PayloadDescription": f"Installs the Hawk AI browser extension from {origin.origin} and keeps it up to date.",
        "PayloadScope": "System",
        "PayloadContent": payloads,
    }
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        *_plist_value(profile, ""),
        "</plist>",
    ]
    return "\n".join(lines) + "\n"


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def macos_defaults(extension_id: str, update_url: str, storage: dict[str, Any]) -> str:
    """For a test Mac only: managed preferences written by hand (an MDM profile is the way for everyone else)."""

    lines = [
        "# For a test Mac only: on managed Macs, deploy the configuration profile with your MDM instead.",
        "# Then quit and reopen the browser, and check chrome://policy (edge://policy, brave://policy).",
    ]
    for browser in BROWSERS.values():
        domain = f"/Library/Managed Preferences/{browser['macos']}"
        lines.append(f"sudo defaults write {_shell_quote(domain)} ExtensionInstallForcelist -array {_shell_quote(f'{extension_id};{update_url}')}")
        lines.append(
            f"sudo defaults write {_shell_quote(domain)} ExtensionSettings -dict-add {extension_id} "
            f"{_shell_quote(_plist_inline(extension_settings(extension_id, update_url)[extension_id]))}"
        )
        ext_domain = f"/Library/Managed Preferences/{browser['macos']}.extensions.{extension_id}"
        for key, value in storage.items():
            if isinstance(value, bool):
                lines.append(f"sudo defaults write {_shell_quote(ext_domain)} {key} -bool {'true' if value else 'false'}")
            else:
                lines.append(f"sudo defaults write {_shell_quote(ext_domain)} {key} -string {_shell_quote(str(value))}")
    return "\n".join(lines) + "\n"


def _plist_inline(value: dict[str, Any]) -> str:
    """An old-style plist dictionary, as ``defaults write ... -dict-add <key> '<value>'`` takes one."""

    parts = []
    for key, inner in value.items():
        if isinstance(inner, bool):
            text = "<true/>" if inner else "<false/>"
        elif isinstance(inner, list):
            text = "<array>" + "".join(f"<string>{escape(str(item))}</string>" for item in inner) + "</array>"
        else:
            text = f"<string>{escape(str(inner))}</string>"
        parts.append(f"<key>{escape(key)}</key>{text}")
    return f"<dict>{''.join(parts)}</dict>"


def linux_policy(extension_id: str, update_url: str, storage: dict[str, Any]) -> dict[str, Any]:
    return {
        "ExtensionInstallForcelist": [f"{extension_id};{update_url}"],
        "ExtensionSettings": extension_settings(extension_id, update_url),
        "3rdparty": {"extensions": {extension_id: storage}},
    }


def google_admin(extension_id: str, update_url: str, storage: dict[str, Any]) -> dict[str, Any]:
    policy = {key: {"Value": value} for key, value in storage.items()}
    return {
        "steps": [
            "Sign in to the Google Admin console (admin.google.com) as an administrator.",
            "Go to Devices > Chrome > Apps & extensions > Users & browsers, and choose the organisational unit.",
            "Click the yellow + button, then \"Add Chrome app or extension by ID\".",
            f"Enter the extension ID {extension_id}, choose \"From a custom URL\", enter {update_url}, and save.",
            "Set the extension's Installation policy to \"Force install\".",
            "In \"Policy for extensions\", paste the JSON below (the extension's own settings), then save.",
            "If you block extensions on some sites (runtime host permissions), add these AI sites to the extension's "
            f"allowed hosts: {', '.join(extension_catalogue.catalogue_hosts())}.",
        ],
        "policyForExtensions": policy,
    }


def chrome_policy(release: Release, origin: Origin) -> dict[str, Any]:
    if not release.signed or not release.extension_id:
        raise DownloadUnavailable(404, UNSIGNED_MESSAGE)
    extension_id = release.extension_id
    update_url = origin.url(UPDATES_PATH)
    storage = managed_storage(origin)
    notes = [
        "Chrome and Edge install an extension from outside their stores by policy only on managed computers: Windows "
        "joined to an Active Directory domain (or enrolled in Chrome Browser Cloud Management / Intune), Macs with the "
        "profile installed by an MDM, and Linux with the policy file.",
        "The browser fetches the update feed and the .crx itself, so it must trust this server's certificate.",
        "After the policy is applied, chrome://policy (edge://policy, brave://policy) lists it; the extension installs "
        "within minutes and then checks this server for a new version every few hours.",
        "ExtensionSettings lists the AI sites in runtime_allowed_hosts, so a runtime_blocked_hosts rule of your own never "
        "keeps Hawk AI off them. An AI site this server adds after the extension's release also needs the extension's "
        "optional site access once: each person clicks \"Allow Hawk AI on new AI sites\" in the extension's options "
        "(Chrome has no policy that grants it).",
    ]
    plain = plain_http_fallback(origin)
    if plain:
        notes.append(
            "This server uses a self-signed certificate: install it as trusted on the computers first, or browsers will "
            f"not fetch the update feed. (Plain http is also served, at {plain.origin}.)"
        )
    return {
        "extensionId": extension_id,
        "version": release.version,
        "updateUrl": update_url,
        "crxUrl": origin.url(CRX_PATH),
        "backendUrl": origin.api,
        "extensionInstallForcelist": f"{extension_id};{update_url}",
        "extensionSettings": extension_settings(extension_id, update_url),
        "managedStorage": storage,
        "browsers": {key: {"name": value["name"], "windowsRegistry": value["registry"], "macosDomain": value["macos"], "linuxFile": value["linux"]} for key, value in BROWSERS.items()},
        "snippets": {
            "windowsReg": {key: windows_reg(extension_id, update_url, storage, key) for key in BROWSERS},
            "macosMobileconfig": mobileconfig(extension_id, update_url, storage, origin),
            "macosDefaults": macos_defaults(extension_id, update_url, storage),
            "linuxJson": json.dumps(linux_policy(extension_id, update_url, storage), indent=2) + "\n",
            "googleAdmin": google_admin(extension_id, update_url, storage),
        },
        "notes": notes,
    }


# ---- The list of downloads --------------------------------------------------------------------------------------------


def downloads(release: Release | None, origin: Origin) -> dict[str, Any]:
    extension: dict[str, Any] = {
        "id": "browser-extension",
        "kind": "browser-extension",
        "name": "Hawk AI browser extension",
        "description": "Sees AI use in the browser and applies your policies to it.",
        "browsers": ["Chrome", "Edge", "Brave"],
        "available": release is not None,
        "version": release.version if release else None,
        "signed": bool(release and release.signed),
        "extensionId": release.extension_id if release and release.signed else None,
        "files": [],
        "managedInstall": None,
        "steps": {
            "unpacked": [
                "Download the .zip and unzip it into a folder you keep (the browser loads it from there).",
                "Open chrome://extensions (edge://extensions, brave://extensions) and turn on Developer mode.",
                "Click \"Load unpacked\" and choose the unzipped hawk-ai-extension folder.",
                "Open the extension's options and sign in: it already points at this server.",
            ],
            "managed": [
                "Open the managed install instructions below and copy the policy for your browsers and systems.",
                "Apply it with Group Policy, Intune, your MDM or the Google Admin console.",
                "The extension installs on every managed browser and updates itself from this server.",
            ],
        },
    }
    if release is None:
        extension["message"] = MISSING_MESSAGE
        return {"downloads": [extension]}
    zip_bytes = build_zip(release, origin)
    extension["files"].append({
        "id": "zip",
        "label": "Download for Load unpacked (.zip)",
        "name": zip_name(release),
        "path": ZIP_PATH,
        "url": origin.url(ZIP_PATH),
        "size": len(zip_bytes),
        "contentType": "application/zip",
    })
    if release.signed:
        extension["files"].append({
            "id": "crx",
            "label": "Signed package (.crx)",
            "name": CRX_FILE,
            "path": CRX_PATH,
            "url": origin.url(CRX_PATH),
            "size": release.crx_size,
            "sha256": release.crx_sha256,
            "contentType": "application/x-chrome-extension",
        })
        extension["managedInstall"] = {
            "label": "Managed install (IT)",
            "path": POLICY_PATH,
            "url": origin.url(POLICY_PATH),
            "updateUrl": origin.url(UPDATES_PATH),
        }
    else:
        extension["message"] = UNSIGNED_MESSAGE
    return {"downloads": [extension]}
