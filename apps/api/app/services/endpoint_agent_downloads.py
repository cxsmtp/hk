"""The Windows endpoint agent (user mode) offered for download: the MSI, its SHA-256 and whether it is signed, and the
silent-install commands for Intune, Configuration Manager and Group Policy (app/api/routers/downloads.py; the console's
Deployments → Windows endpoint agent and the sign-in page's Downloads).

Where the MSI comes from, first match wins:

1. ``HAWK_ENDPOINT_AGENT_RELEASE_DIR`` (default /workspace/endpoint-agent-release): ``release.json`` and
   ``HawkAIEndpointAgent-x64.msi`` as apps/endpoint-agent/scripts/windows/build_user_mode_msi.ps1 writes them (the
   GitHub release of a version tag carries both). The file is offered only when it matches its release.json, and this
   server serves it.
2. ``HAWK_ENDPOINT_AGENT_MSI_URL`` (https only) with ``HAWK_ENDPOINT_AGENT_MSI_SHA256``, and optionally
   ``HAWK_ENDPOINT_AGENT_MSI_VERSION`` / ``HAWK_ENDPOINT_AGENT_MSI_SIGNED=true``: the console links to that address
   (e.g. the release asset, or the company's software share) and shows the digest to check.

Nothing secret is in any answer. The enrolment token is made separately, by an administrator
(POST /endpoint-agent/msi-enrollment-tokens), shown once, and never stored in plain text.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.services.extension_downloads import Origin

MSI_NAME = "HawkAIEndpointAgent-x64.msi"
MSI_PATH = "/downloads/" + MSI_NAME
INFO_PATH = "/downloads/windows-endpoint-agent"
MAX_MSI_BYTES = 512 * 1024 * 1024
MISSING_MESSAGE = (
    "This server has no Windows endpoint agent package yet. Put release.json and HawkAIEndpointAgent-x64.msi from the "
    "GitHub release in HAWK_ENDPOINT_AGENT_RELEASE_DIR, or set HAWK_ENDPOINT_AGENT_MSI_URL and "
    "HAWK_ENDPOINT_AGENT_MSI_SHA256."
)
EVALUATION_NOTE = (
    "Evaluation only: this MSI is unsigned and this server is reached over plain HTTP, so nothing proves the package "
    "on the way to the device is the one built. Use the signed release and an https:// server address for production."
)
UNSIGNED_NOTE = (
    "This build is not code-signed: Windows SmartScreen warns when it is opened by hand, and it installs only with "
    "SECURITY_PROFILE=development (evaluation). Production rollouts need the signed release."
)
KERNEL_FLOOR_NOTE = (
    "User mode only: AI tool discovery and policy through this server, with a TPM-bound device identity. The kernel "
    "floor (file and network enforcement below user mode) is a separate managed package that needs a "
    "Microsoft-allocated minifilter altitude and Hardware Dev Center signing; this MSI does not include it."
)
TOKEN_PLACEHOLDER = "<ENROLLMENT_TOKEN>"
_VERSION = re.compile(r"^\d+\.\d+\.\d+$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_GUID = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
_URL = re.compile(r"^https://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~%/+-]*)?$")
_SIGNING = ("none", "pfx", "trusted-signing", "external")


@dataclass(frozen=True)
class AgentRelease:
    version: str
    sha256: str
    size: int | None
    signed: bool
    signing: str
    signer: str
    product_code: str
    file: Path | None  # served by this server
    url: str | None  # or linked to


def release_dir() -> Path:
    return Path(str(os.environ.get("HAWK_ENDPOINT_AGENT_RELEASE_DIR") or settings.hawk_endpoint_agent_release_dir))


def _stamp(root: Path) -> str:
    parts = []
    for name in ("release.json", MSI_NAME):
        try:
            stat = (root / name).stat()
            parts.append(f"{stat.st_mtime_ns}:{stat.st_size}")
        except OSError:
            parts.append("-")
    return "|".join(parts)


@functools.lru_cache(maxsize=4)
def _load_dir(root_text: str, stamp: str) -> AgentRelease | None:
    del stamp  # the cache key: a new release.json or MSI is read again
    root = Path(root_text)
    try:
        raw = json.loads((root / "release.json").read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict) or raw.get("schema") != "hawk.endpoint-agent-release" or raw.get("file") != MSI_NAME:
        return None
    version = str(raw.get("version") or "")
    expected = str(raw.get("sha256") or "").lower()
    if not _VERSION.match(version) or not _SHA256.match(expected):
        return None
    path = root / MSI_NAME
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MSI_BYTES:
            return None
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
                size += len(chunk)
    except OSError:
        return None
    if digest.hexdigest() != expected:
        return None
    signing = str(raw.get("signing") or "none")
    product_code = str(raw.get("product_code") or "")
    return AgentRelease(
        version=version,
        sha256=expected,
        size=size,
        signed=raw.get("signed") is True,
        signing=signing if signing in _SIGNING else "none",
        signer=str(raw.get("signer") or "")[:256],
        product_code=product_code if _GUID.match(product_code) else "",
        file=path,
        url=None,
    )


def _load_url() -> AgentRelease | None:
    url = str(os.environ.get("HAWK_ENDPOINT_AGENT_MSI_URL") or "").strip()
    sha = str(os.environ.get("HAWK_ENDPOINT_AGENT_MSI_SHA256") or "").strip().lower()
    if not url or not _URL.match(url) or not _SHA256.match(sha):
        return None
    version = str(os.environ.get("HAWK_ENDPOINT_AGENT_MSI_VERSION") or "").strip()
    signed = str(os.environ.get("HAWK_ENDPOINT_AGENT_MSI_SIGNED") or "").strip().lower() in ("1", "true", "yes")
    return AgentRelease(
        version=version if _VERSION.match(version) else "",
        sha256=sha,
        size=None,
        signed=signed,
        signing="external" if signed else "none",
        signer="",
        product_code="",
        file=None,
        url=url,
    )


def open_verified(release: AgentRelease):
    """Open the MSI once and hash *that* handle against release.json; return it rewound, or None.

    The download streams from the same handle, so the bytes served are the bytes checked (no cache keyed on the
    file's time and size, which a same-size, same-time swap would fool).
    """

    if release.file is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(release.file, flags)
    except OSError:
        return None
    handle = os.fdopen(fd, "rb")
    try:
        if os.fstat(handle.fileno()).st_size > MAX_MSI_BYTES:
            raise OSError("too large")
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
        if digest.hexdigest() != release.sha256:
            raise OSError("digest mismatch")
        handle.seek(0)
        return handle
    except OSError:
        handle.close()
        return None


def load_release() -> AgentRelease | None:
    root = release_dir()
    return _load_dir(str(root), _stamp(root)) or _load_url()


def install_commands(server_url: str, token: str = TOKEN_PLACEHOLDER, *, signed: bool, product_code: str = "") -> dict[str, Any]:
    """The silent commands for each tool. ``token`` is the placeholder unless an administrator just made one."""

    profile = "" if signed else " SECURITY_PROFILE=development"
    install = f'msiexec /i {MSI_NAME} /qn /norestart SERVER_URL="{server_url}" ENROLLMENT_TOKEN="{token}"{profile}'
    uninstall = f"msiexec /x {product_code} /qn /norestart" if product_code else f"msiexec /x {MSI_NAME} /qn /norestart"
    return {
        "install": install,
        "uninstall": uninstall,
        "logInstall": install.replace("/qn /norestart", '/qn /norestart /l*v "%TEMP%\\HawkAIEndpointAgent-install.log"', 1),
        "intune": {
            "steps": [
                f"Wrap {MSI_NAME} with the Microsoft Win32 Content Prep Tool (IntuneWinAppUtil.exe) and add it in "
                "Intune → Apps → Windows → Windows app (Win32).",
                "Install behaviour: System. Device restart behaviour: No specific action.",
                "Detection rule: MSI, with the product code Intune reads from the package"
                + (f" ({product_code})." if product_code else "."),
                "Each enrolment token enrols one device and is single-use: assign the app to one device per token, "
                "or deploy with no token and enrol from Deployments → Windows endpoint agent later.",
            ],
            "install": install,
            "uninstall": uninstall,
        },
        "configMgr": {
            "steps": [
                "Configuration Manager: create an application of type Windows Installer (*.msi file) from the share "
                "that holds the MSI, then set the installation program below; install for system, whether or not a "
                "user is logged on.",
            ],
            "install": install,
            "uninstall": uninstall,
        },
        "gpo": {
            "steps": [
                "Group Policy software installation cannot pass properties to an MSI: run the command below from a "
                "computer startup script (Computer Configuration → Policies → Windows Settings → Scripts → Startup), "
                "pointing at the MSI on a share the computer accounts can read.",
            ],
            "install": install.replace(MSI_NAME, f"\\\\fileserver\\share\\{MSI_NAME}", 1),
            "uninstall": uninstall,
        },
        "notes": [
            "ENROLLMENT_TOKEN is hidden from the installer's log and kept only until the device has enrolled.",
            "The token appears in the msiexec command line, and Intune and Configuration Manager keep that command in "
            "their app definitions and logs: make one short-lived token per device (15 or 60 minutes) and only use "
            "the 4-hour or 24-hour lifetimes for a staged rollout you watch.",
        ],
    }


def download_item(release: AgentRelease | None, origin: Origin) -> dict[str, Any]:
    """The Windows endpoint agent's entry in GET /downloads (and GET /downloads/windows-endpoint-agent)."""

    item: dict[str, Any] = {
        "id": "windows-endpoint-agent",
        "kind": "windows-endpoint-agent",
        "name": "Hawk AI Endpoint Agent for Windows (user mode)",
        "description": KERNEL_FLOOR_NOTE,
        "available": release is not None,
        "version": release.version if release and release.version else None,
        "signed": bool(release and release.signed),
        "signing": release.signing if release else "none",
        "signer": release.signer if release else "",
        "productCode": release.product_code if release else "",
        "files": [],
        "serverUrl": origin.api,
        "commands": install_commands(
            origin.api,
            signed=bool(release and release.signed),
            product_code=release.product_code if release else "",
        ),
        "steps": {
            "install": [
                "Download the MSI and check its SHA-256 (PowerShell: Get-FileHash .\\HawkAIEndpointAgent-x64.msi).",
                "In the console, Deployments → Windows endpoint agent: make a one-time enrolment token (administrators).",
                "Install silently with the command for your tool; the service enrols the device with its TPM key and "
                "deletes the token.",
            ],
        },
        "notes": [KERNEL_FLOOR_NOTE] + ([] if release and release.signed else [UNSIGNED_NOTE]),
        "evaluationOnly": not (release and release.signed) and origin.api.lower().startswith("http://"),
    }
    if item["evaluationOnly"]:
        item["notes"].append(EVALUATION_NOTE)
    if release is None:
        item["message"] = MISSING_MESSAGE
        return item
    item["files"].append({
        "id": "msi",
        "label": f"Download {MSI_NAME}",
        "name": MSI_NAME,
        "path": MSI_PATH if release.file else None,
        "url": origin.url(MSI_PATH) if release.file else release.url,
        "size": release.size,
        "sha256": release.sha256,
        "contentType": "application/x-msi",
    })
    return item
